//! PHP lowering into the language-neutral executable-semantics IR.
//!
//! This adapter reads tree-sitter structure directly. Graph construction,
//! abrupt-completion routing, cleanup specialization, and immutable adjacency
//! storage remain owned by the shared semantic substrate.

use brokk_bifrost_analysis::analyzer::semantic::inventory::{
    ProcedureInventoryBuilder, ProcedureInventoryOutcome,
};
use brokk_bifrost_analysis::analyzer::semantic::inventory::{
    ProcedureLoweringInput, ProcedureTreeWalkOutcome, ProcedureWalkScopes, ProcedureWalkStep,
    walk_procedure_tree,
};
use brokk_bifrost_analysis::analyzer::semantic::lowering::{
    CallSiteScaffold, CleanupRoutePlanner, ControlTarget, PointMetadata, ProcedureLoweringError,
    ProcedureLoweringSession, ProcedureLoweringStart, drive_and_finish_procedure,
    formal_multiplicity, lexical_capture_destination, lower_procedure_batch, missing_field,
    node_text, nonempty_node_text, source_anchor,
};
use brokk_bifrost_analysis::analyzer::semantic::structural_identity::{
    StructuralNodeIndex, StructuralNodeIndexOutcome,
};
use brokk_bifrost_core::analyzer::tree_walk::children_by_field_name;

use brokk_bifrost_semantic::analyzer::semantic::lowering::DerivedValueHooks;
use brokk_bifrost_semantic::analyzer::semantic::lowering::ShortCircuitKind;

use brokk_bifrost_semantic::analyzer::semantic::lowering::field_matches;

use brokk_bifrost_semantic::analyzer::semantic::lowering::resolve_binding_value;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_loop_flow;

use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_sequential_work;

use brokk_bifrost_core::analyzer::structural::adapter_helpers::first_named_child;
use brokk_bifrost_core::analyzer::tree_walk::{
    child_by_field_or_named_child_of_kinds, first_named_child_of_kind,
    named_children_vec as named_children,
};
use brokk_bifrost_semantic::analyzer::semantic::lowering::schedule_short_circuit_condition;
use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::declared_scalar::DeclaredScalarType;

use brokk_bifrost_analysis::analyzer::declared_scalar::binding_nodes;

use brokk_bifrost_analysis::analyzer::lexical_definitions::formal_parameter_slots_for_owner_with_nodes;
use brokk_bifrost_analysis::analyzer::semantic::cfg::{
    CleanupRegionId, CompletionKind, CompletionRequest, CompletionRoute, ProcedureCfgBuilder,
    ScopeBinding, ScopeFrameId,
};

use brokk_bifrost_semantic::analyzer::semantic::service::ProgramSemanticsLowerer;

use brokk_bifrost_semantic::analyzer::semantic::service::SemanticAdapterIdentity;

use brokk_bifrost_analysis::analyzer::semantic::*;

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::tree_walk::WalkControl;

use brokk_bifrost_core::analyzer::tree_walk::try_walk_named_tree_preorder;

use brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder;

use brokk_bifrost_core::analyzer::model::DispatchExtensibility;

use brokk_bifrost_core::analyzer::model::Language;

use crate::analyzer::PhpAnalyzer;
use brokk_bifrost_analysis::analyzer::i_analyzer::IAnalyzer;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_php::graph::syntax::{
    anonymous_function_capture_entries, clone_object_operand, object_creation_type,
};
use brokk_bifrost_php::graph_support::php_is_constructor_name;
use brokk_bifrost_php::structural::{
    PhpCallArgumentShape, php_call_argument_shape, php_call_argument_value,
};

/// The php adapter lever (#11570): `levers/php-adapter.tokens`. Add a line there
/// when a change alters the semantics this lowerer publishes for unchanged
/// source; see `.agents/docs/cache-identity-levers.md`.
fn adapter_version() -> &'static [u8] {
    brokk_bifrost_core::lever_label!("php-value-semantics", "php-adapter.tokens").as_bytes()
}

impl_program_semantics_provider!(PhpAnalyzer, PhpSemanticLowerer);

pub(crate) struct PhpSemanticLowerer;

impl ProgramSemanticsLowerer for PhpSemanticLowerer {
    fn identity(&self) -> SemanticAdapterIdentity {
        SemanticAdapterIdentity::for_adapter(
            "php",
            adapter_version(),
            b"php-intrafile-execution-defaults-v1",
            DependencyFingerprint::hash_bytes(b"no-intrafile-dependencies"),
        )
    }

    fn capabilities(&self) -> SemanticCapabilities {
        php_capabilities()
    }

    fn lower(
        &self,
        file: &ProjectFile,
        prepared: &PreparedSyntaxTree,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
        _memory_owner: &brokk_bifrost_core::retention_budget::RetentionBudget,
    ) -> Result<SemanticOutcome<Vec<ProcedureSemanticsParts>>, SemanticProviderError> {
        let (specs, mut initial_work) =
            match enumerate_procedures(file, prepared, budget, cancellation)?.into_lowering_input()
            {
                ProcedureLoweringInput::Complete {
                    value,
                    initial_work,
                } => (value, initial_work),
                ProcedureLoweringInput::Stopped(outcome) => return Ok(outcome),
            };

        let structural_node_index = match StructuralNodeIndex::for_source(
            &brokk_bifrost_php::structural::PHP_STRUCTURAL_SPEC,
            prepared,
            budget.limits().nested_entries,
            budget,
            cancellation,
        )? {
            StructuralNodeIndexOutcome::Complete { index, work_items } => {
                initial_work = initial_work.conservative_add(SemanticWork {
                    nested_entries: work_items,
                    ..SemanticWork::default()
                });
                Some(index)
            }
            StructuralNodeIndexOutcome::Exceeded { minimum_work_items } => {
                let work = initial_work.conservative_add(SemanticWork {
                    nested_entries: minimum_work_items,
                    ..SemanticWork::default()
                });
                let exceeded = budget
                    .check_admission(work)
                    .expect_err("structural minimum exceeds the semantic budget");
                return Ok(SemanticOutcome::ExceededBudget {
                    partial: None,
                    exceeded,
                    work,
                });
            }
            StructuralNodeIndexOutcome::Cancelled => {
                return Ok(SemanticOutcome::Cancelled {
                    partial: None,
                    work: initial_work,
                });
            }
        };
        let classes = php_class_inventory(prepared);
        let procedure_targets: HashMap<_, _> = specs
            .iter()
            .map(|spec| (spec.callable.id(), spec))
            .collect();

        lower_procedure_batch(
            &specs,
            initial_work,
            budget,
            cancellation,
            |spec, staged_budget, cancellation| {
                lower_procedure(
                    prepared,
                    &classes,
                    &procedure_targets,
                    structural_node_index.as_ref(),
                    spec,
                    staged_budget,
                    cancellation,
                )
            },
        )
    }
}

fn php_capabilities() -> SemanticCapabilities {
    let mut builder =
        brokk_bifrost_analysis::analyzer::semantic::capabilities::tree_sitter_adapter_capabilities(
        );
    // GuardFacts stays partial: every decision the condition lowering reaches
    // publishes a row, including normalized Boolean constants and integer and
    // null comparisons; unsupported conditions are recorded `Opaque`. Conditional
    // edges this adapter synthesizes
    // outside condition lowering, such as the `??` null gate, the `foreach`
    // header's exhaustion test, and `switch`/`match` arm dispatch, publish no
    // guard row at all (#2443).
    builder = builder.partial(SemanticCapability::GeneratorSuspension);
    // FieldMemory and IndexMemory stay partial: single property and element
    // reads and writes lower into structured memory rows (#2663). Unsupported
    // dynamic, static, destructuring, reference, and variable-variable targets
    // keep their own gaps.
    builder.build()
}

#[derive(Clone)]
struct ProcedureSpec<'tree> {
    id: ProcedureId,
    callable: Node<'tree>,
    body: Node<'tree>,
    locator: SemanticLocator,
    lexical_parent: Option<ProcedureId>,
    kind: ProcedureKind,
    properties: ProcedureProperties,
    returns_value: bool,
    captures: Vec<(Box<str>, Node<'tree>, bool)>,
    incomplete_captures: bool,
    rebound_by_reference: std::collections::HashSet<Box<str>>,
    owns_recovered_syntax: bool,
    source_range_holes: Vec<SourceSpan>,
}

type ProcedureEnumeration<'tree> = ProcedureInventoryOutcome<Vec<ProcedureSpec<'tree>>>;

fn php_file_owns_syntax_recovery(
    root: Node<'_>,
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<
    Result<
        bool,
        brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop,
    >,
    SemanticProviderError,
> {
    use brokk_bifrost_semantic::analyzer::semantic::inventory::charge_prepass;

    if !root.has_error() {
        return Ok(Ok(false));
    }
    if let Err(stop) = charge_prepass(inventory, cancellation) {
        return Ok(Err(stop));
    }
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if node.id() != root.id() && is_nested_php_declaration_boundary(node) {
            continue;
        }
        if node.is_error() || node.is_missing() {
            return Ok(Ok(true));
        }
        let mut cursor = node.walk();
        for child in node.children(&mut cursor) {
            if let Err(stop) = charge_prepass(inventory, cancellation) {
                return Ok(Err(stop));
            }
            if !child.has_error() && !child.is_error() && !child.is_missing() {
                continue;
            }
            stack.push(child);
        }
    }
    Ok(Ok(false))
}

fn enumerate_procedures<'tree>(
    file: &ProjectFile,
    prepared: &'tree PreparedSyntaxTree,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<ProcedureEnumeration<'tree>, SemanticProviderError> {
    let root = prepared.tree().root_node();
    let mut inventory =
        ProcedureInventoryBuilder::new(file, prepared.dialect(), root, "php-source", budget)?;
    let root_path = inventory.root_path();
    let file_owns_recovery = match php_file_owns_syntax_recovery(
        root,
        &mut inventory,
        cancellation,
    )? {
        Ok(owns) => owns,
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
    };
    let mut file_has_executable = false;
    if !file_owns_recovery {
        use brokk_bifrost_semantic::analyzer::semantic::inventory::charge_prepass;
        match visit_php_top_level_executable_statements(
            root,
            || charge_prepass(&mut inventory, cancellation),
            |_| {
                file_has_executable = true;
                Ok(false)
            },
        ) {
            Ok(()) => {}
            Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
            Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
        }
    }
    let mut file_init_id = None;
    let specs = match walk_procedure_tree(
        root,
        root_path,
        &mut inventory,
        cancellation,
        named_children,
        |frame, inventory| {
            if frame.node.id() == root.id() && (file_owns_recovery || file_has_executable) {
                let anchor =
                    source_anchor(root, 0).map_err(SemanticProviderError::invalid_identity)?;
                let identity = match inventory.allocate_procedure(
                    root_path,
                    DeclarationSegmentKind::Initializer,
                    Some(FILE_INITIALIZER_SEGMENT_NAME),
                    anchor,
                )? {
                    Ok(identity) => identity,
                    Err(stop) => return Ok(ProcedureWalkStep::ExceededBudget(stop)),
                };
                file_init_id = Some(identity.id);
                let mut properties =
                    ProcedureProperties::new(ConstructionReturn::MayReplaceAllocation);
                properties.is_static = true;
                properties.is_synthetic = true;
                properties.invocation = ProcedureInvocationKind::Immediate;
                properties.dispatch_extensibility = DispatchExtensibility::Closed;
                return Ok(ProcedureWalkStep::Continue {
                    value: Some(ProcedureSpec {
                        id: identity.id,
                        callable: root,
                        body: root,
                        locator: identity.locator,
                        lexical_parent: None,
                        kind: ProcedureKind::Initializer,
                        properties,
                        returns_value: false,
                        captures: Vec::new(),
                        incomplete_captures: false,
                        rebound_by_reference: Default::default(),
                        owns_recovered_syntax: file_owns_recovery,
                        source_range_holes: Vec::new(),
                    }),
                    scopes: ProcedureWalkScopes {
                        child_lexical_parent: file_init_id,
                        child_declaration_path: frame.declaration_path,
                        container_body: None,
                        callable_body: None,
                    },
                });
            }
            let is_type = matches!(
                frame.node.kind(),
                "class_declaration"
                    | "interface_declaration"
                    | "trait_declaration"
                    | "enum_declaration"
                    | "declaration_list"
            );
            let lexical_parent = if (frame.node.kind() == "function_definition" || is_type)
                && frame.lexical_parent == file_init_id
            {
                None
            } else {
                frame.lexical_parent
            };
            let mut container_body = None;
            if let Some(segment_kind) = declaration_container_kind(frame.node) {
                let name = declaration_container_name(prepared.source(), frame.node);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                let container_path = inventory.push_container(
                    frame.declaration_path,
                    segment_kind,
                    name.as_deref(),
                    anchor,
                )?;
                if let Some(body) = frame.node.child_by_field_name("body") {
                    container_body = Some((body.id(), container_path));
                }
            }

            let mut callable_body = None;
            let value = if let Some((kind, segment_kind, body, properties, returns_value)) =
                callable_shape(prepared.source(), frame.node, lexical_parent)
            {
                let name = callable_name(prepared.source(), frame.node);
                let anchor = source_anchor(frame.node, 0)
                    .map_err(SemanticProviderError::invalid_identity)?;
                let identity = match inventory.allocate_procedure(
                    frame.declaration_path,
                    segment_kind,
                    name.as_deref(),
                    anchor,
                )? {
                    Ok(identity) => identity,
                    Err(stop) => return Ok(ProcedureWalkStep::ExceededBudget(stop)),
                };
                callable_body = Some((body.id(), identity.id, identity.declaration_path));
                Some(ProcedureSpec {
                    id: identity.id,
                    callable: frame.node,
                    body,
                    locator: identity.locator,
                    lexical_parent,
                    kind,
                    properties,
                    returns_value,
                    captures: Vec::new(),
                    incomplete_captures: false,
                    rebound_by_reference: Default::default(),
                    owns_recovered_syntax: false,
                    source_range_holes: Vec::new(),
                })
            } else {
                None
            };
            Ok(ProcedureWalkStep::Continue {
                value,
                scopes: ProcedureWalkScopes {
                    child_lexical_parent: lexical_parent,
                    child_declaration_path: frame.declaration_path,
                    container_body,
                    callable_body,
                },
            })
        },
    )? {
        ProcedureTreeWalkOutcome::Complete(specs) => specs,
        ProcedureTreeWalkOutcome::ExceededBudget(stop) => return Ok(stop.into_outcome()),
        ProcedureTreeWalkOutcome::Cancelled => return Ok(inventory.cancelled()),
    };

    let mut specs = specs;
    match inventory_php_holes(root, &mut specs, &mut inventory, cancellation)? {
        Ok(()) => {}
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
    }
    match inventory_php_captures(prepared.source(), &mut specs, &mut inventory, cancellation) {
        Ok(()) => {}
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Budget(stop)) => return Ok(stop.into_outcome()),
        Err(brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop::Cancelled) => return Ok(inventory.cancelled()),
    }
    Ok(inventory.complete(specs))
}

fn inventory_php_holes(
    root: Node<'_>,
    specs: &mut [ProcedureSpec<'_>],
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<
    Result<
        (),
        brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop,
    >,
    SemanticProviderError,
> {
    use brokk_bifrost_semantic::analyzer::semantic::inventory::charge_prepass;
    let callable_specs: HashMap<_, _> = specs
        .iter()
        .enumerate()
        .map(|(i, spec)| (spec.callable.id(), i))
        .collect();
    let owner = callable_specs.get(&root.id()).copied();
    let mut stack = vec![(root, owner)];
    while let Some((node, owner)) = stack.pop() {
        if let Err(stop) = charge_prepass(inventory, cancellation) {
            return Ok(Err(stop));
        }
        let boundary = node.id() != root.id() && is_nested_php_declaration_boundary(node);
        if boundary && let Some(index) = owner {
            let hole = if matches!(node.kind(), "anonymous_function" | "arrow_function") {
                node.child_by_field_name("body")
            } else {
                Some(node)
            };
            if let Some(hole) = hole {
                specs[index].source_range_holes.push(
                    source_anchor(hole, 0)
                        .map_err(SemanticProviderError::invalid_identity)?
                        .span(),
                );
            }
        }
        let nested = callable_specs.get(&node.id()).copied().filter(|_| boundary);
        for child in named_children(node).into_iter().rev() {
            let child_owner = if let Some(index) = nested {
                (child.id() == specs[index].body.id()).then_some(index)
            } else if boundary {
                None
            } else {
                owner
            };
            stack.push((child, child_owner));
        }
    }
    Ok(Ok(()))
}

fn inventory_php_captures<'tree>(
    source: &str,
    specs: &mut [ProcedureSpec<'tree>],
    inventory: &mut ProcedureInventoryBuilder<'_>,
    cancellation: &CancellationToken,
) -> Result<(), brokk_bifrost_semantic::analyzer::semantic::inventory::ProcedureInventoryPrepassStop>
{
    use brokk_bifrost_semantic::analyzer::semantic::inventory::charge_prepass;
    use std::collections::HashSet;
    let indices: HashMap<_, _> = specs.iter().enumerate().map(|(i, s)| (s.id, i)).collect();
    let mut bindings = vec![HashSet::<Box<str>>::new(); specs.len()];
    let mut parameters = vec![HashSet::<Box<str>>::new(); specs.len()];
    // Ordered capture demands per callable; `demanded` mirrors their names so
    // deduplication stays linear in the charged traversal.
    let mut demands = vec![Vec::<(Box<str>, Node<'tree>)>::new(); specs.len()];
    let mut demanded = vec![HashSet::<Box<str>>::new(); specs.len()];
    let mut reference_demands = vec![Vec::<(Box<str>, Node<'tree>)>::new(); specs.len()];
    let mut receiver_demands = vec![false; specs.len()];
    for (i, spec) in specs.iter_mut().enumerate() {
        charge_prepass(inventory, cancellation)?;
        if let Some(parameters) = spec.callable.child_by_field_name("parameters") {
            for param in named_children(parameters) {
                if let Some(name) = param.child_by_field_name("name") {
                    let name = if name.kind() == "by_ref" {
                        first_named_child(name).unwrap_or(name)
                    } else {
                        name
                    };
                    bindings[i].insert(php_variable_name(source, name).into());
                }
            }
        }
        parameters[i] = bindings[i].clone();
        if spec.callable.kind() == "anonymous_function" {
            for (node, by_ref) in anonymous_function_capture_entries(spec.callable) {
                charge_prepass(inventory, cancellation)?;
                if by_ref {
                    spec.incomplete_captures = true;
                    reference_demands[i].push((php_variable_name(source, node).into(), node));
                } else {
                    let name = php_variable_name(source, node);
                    if !bindings[i].contains(name) && demanded[i].insert(name.into()) {
                        demands[i].push((name.into(), node));
                    }
                }
            }
        }
        let mut stack = vec![spec.body];
        while let Some(node) = stack.pop() {
            charge_prepass(inventory, cancellation)?;
            if is_nested_php_declaration_boundary(node) {
                continue;
            }
            if node.kind() == "dynamic_variable_name" || php_symbol_table_function(source, node) {
                spec.incomplete_captures = true;
            }
            if node.kind() == "assignment_expression"
                && let Some(left) = node.child_by_field_name("left")
                && left.kind() == "variable_name"
            {
                bindings[i].insert(php_variable_name(source, left).into());
            }
            if node.kind() == "foreach_statement" {
                for target in php_foreach_targets(node).0 {
                    bindings[i].insert(php_variable_name(source, target).into());
                }
            }
            if node.kind() == "catch_clause"
                && let Some(target) = node.child_by_field_name("name")
                && target.kind() == "variable_name"
            {
                bindings[i].insert(php_variable_name(source, target).into());
            }
            if node.kind() == "variable_name" {
                let name = php_variable_name(source, node);
                if name == "this" {
                    spec.incomplete_captures = true;
                    receiver_demands[i] = true;
                }
                if spec.callable.kind() == "arrow_function"
                    && name != "this"
                    && name != "GLOBALS"
                    && name != "_SESSION"
                    && !PHP_REQUEST_SUPERGLOBALS.contains(&name)
                {
                    let parent = node.parent();
                    let static_name = parent.is_some_and(|p| {
                        p.kind() == "scoped_property_access_expression"
                            && p.child_by_field_name("name")
                                .is_some_and(|n| n.id() == node.id())
                    });
                    if !static_name
                        && !parameters[i].contains(name)
                        && demanded[i].insert(name.into())
                    {
                        demands[i].push((name.into(), node));
                    }
                }
            }
            stack.extend(named_children(node).into_iter().rev());
        }
    }
    for i in (0..specs.len()).rev() {
        if let Some(parent) = specs[i]
            .lexical_parent
            .and_then(|id| indices.get(&id).copied())
            && specs[parent].callable.kind() == "arrow_function"
        {
            for (name, node) in demands[i]
                .iter()
                .chain(&reference_demands[i])
                .cloned()
                .collect::<Vec<_>>()
            {
                charge_prepass(inventory, cancellation)?;
                if !parameters[parent].contains(&name) && demanded[parent].insert(name.clone()) {
                    demands[parent].push((name, node));
                }
            }
        }
        if let Some(parent) = specs[i]
            .lexical_parent
            .and_then(|id| indices.get(&id).copied())
            && receiver_demands[i]
            && matches!(
                specs[parent].callable.kind(),
                "arrow_function" | "anonymous_function"
            )
            && !specs[parent].properties.is_static
        {
            receiver_demands[parent] = true;
            specs[parent].incomplete_captures = true;
        }
    }
    for i in 0..specs.len() {
        if let Some(parent) = specs[i]
            .lexical_parent
            .and_then(|id| indices.get(&id).copied())
        {
            for (name, node) in &demands[i] {
                charge_prepass(inventory, cancellation)?;
                if bindings[parent].contains(name) {
                    specs[i].captures.push((name.clone(), *node, false));
                    bindings[i].insert(name.clone());
                } else {
                    specs[i].incomplete_captures = true;
                }
            }
            for (name, node) in &reference_demands[i] {
                charge_prepass(inventory, cancellation)?;
                if bindings[parent].contains(name) {
                    specs[i].captures.push((name.clone(), *node, true));
                    specs[i].rebound_by_reference.insert(name.clone());
                    specs[parent].rebound_by_reference.insert(name.clone());
                    bindings[i].insert(name.clone());
                }
            }
        } else if !demands[i].is_empty() {
            specs[i].incomplete_captures = true;
        }
    }
    Ok(())
}

fn php_declare_directives_are_compile_time_only(node: Node<'_>) -> bool {
    let directives = named_children(node)
        .into_iter()
        .filter(|child| child.kind() == "declare_directive")
        .collect::<Vec<_>>();
    !directives.is_empty()
        && !node.has_error()
        && directives.into_iter().all(|directive| {
            directive
                .child(0)
                .is_some_and(|name| matches!(name.kind(), "strict_types" | "encoding"))
        })
}

fn php_declare_has_block_body(node: Node<'_>) -> bool {
    let mut cursor = node.walk();
    node.children(&mut cursor).any(|child| {
        matches!(
            child.kind(),
            ":" | "enddeclare" | "compound_statement" | "colon_block"
        )
    })
}

fn php_declare_compile_time_only(node: Node<'_>) -> bool {
    php_declare_directives_are_compile_time_only(node)
        && !php_declare_has_block_body(node)
        && named_children(node).into_iter().all(|child| {
            child.kind() == "declare_directive"
                || is_comment_kind(child.kind())
                || child.kind() == "empty_statement"
        })
}

fn visit_php_top_level_executable_statements<'tree, E>(
    root: Node<'tree>,
    mut charge: impl FnMut() -> Result<(), E>,
    mut visit: impl FnMut(Node<'tree>) -> Result<bool, E>,
) -> Result<(), E> {
    let mut stack = Vec::new();
    let mut root_cursor = root.walk();
    if root_cursor.goto_first_child() {
        stack.push((root_cursor, false));
    }
    while let Some((mut cursor, inside_error)) = stack.pop() {
        'siblings: loop {
            let node = cursor.node();
            if node.is_named() {
                charge()?;
                if !inside_error || is_statement_or_error(node) {
                    match node.kind() {
                        "ERROR" => {
                            let mut children = node.walk();
                            if children.goto_first_child() {
                                if cursor.goto_next_sibling() {
                                    stack.push((cursor, inside_error));
                                }
                                stack.push((children, true));
                                break 'siblings;
                            }
                        }
                        "namespace_definition" => {
                            if let Some(body) = node.child_by_field_name("body") {
                                let mut children = body.walk();
                                if children.goto_first_child() {
                                    if cursor.goto_next_sibling() {
                                        stack.push((cursor, inside_error));
                                    }
                                    stack.push((children, inside_error));
                                    break 'siblings;
                                }
                            }
                        }
                        "php_tag"
                        | "php_end_tag"
                        | "text_interpolation"
                        | "text"
                        | "comment"
                        | "empty_statement"
                        | "namespace_use_declaration"
                        | "function_definition"
                        | "class_declaration"
                        | "interface_declaration"
                        | "trait_declaration"
                        | "enum_declaration" => {}
                        "declare_statement" if php_declare_compile_time_only(node) => {}
                        _ => {
                            if !visit(node)? {
                                return Ok(());
                            }
                        }
                    }
                }
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    Ok(())
}

fn declaration_container_kind(node: Node<'_>) -> Option<DeclarationSegmentKind> {
    match node.kind() {
        "namespace_definition" => Some(DeclarationSegmentKind::Namespace),
        "class_declaration"
        | "interface_declaration"
        | "trait_declaration"
        | "enum_declaration"
        | "anonymous_class" => Some(DeclarationSegmentKind::Type),
        _ => None,
    }
}

use brokk_bifrost_analysis::analyzer::common::declaration_container_name;

fn callable_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    if node.kind() == "property_hook" {
        let hook = property_hook_name(node).and_then(|name| nonempty_node_text(source, name))?;
        let property =
            enclosing_property_name(source, node).unwrap_or_else(|| Box::<str>::from("<property>"));
        return Some(format!("{property}.{hook}").into_boxed_str());
    }
    brokk_bifrost_semantic::analyzer::semantic::lowering::callable_name_with_binding(
        source,
        node,
        || enclosing_binding_name(source, node),
    )
}

fn enclosing_property_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let mut parent = node.parent();
    while let Some(candidate) = parent {
        if candidate.kind() == "property_declaration" {
            return named_children(candidate)
                .into_iter()
                .find(|child| child.kind() == "property_element")
                .and_then(|element| {
                    element
                        .child_by_field_name("name")
                        .or_else(|| element.named_child(0))
                })
                .and_then(|name| nonempty_node_text(source, name))
                .map(Box::<str>::from);
        }
        parent = candidate.parent();
    }
    None
}

fn enclosing_binding_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let mut value = node;
    loop {
        let parent = value.parent()?;
        match parent.kind() {
            "parenthesized_expression" => value = parent,
            "assignment_expression" if field_matches(parent, "right", value) => {
                return parent
                    .child_by_field_name("left")
                    .and_then(|left| nonempty_node_text(source, left))
                    .map(Box::<str>::from);
            }
            "argument" | "return_statement" => return None,
            _ => return None,
        }
    }
}

fn callable_shape<'tree>(
    source: &str,
    node: Node<'tree>,
    lexical_parent: Option<ProcedureId>,
) -> Option<(
    ProcedureKind,
    DeclarationSegmentKind,
    Node<'tree>,
    ProcedureProperties,
    bool,
)> {
    let body = node.child_by_field_name("body")?;
    let (kind, segment_kind, is_static, returns_value) = match node.kind() {
        "function_definition" => (
            if lexical_parent.is_some() {
                ProcedureKind::LocalFunction
            } else {
                ProcedureKind::Function
            },
            if lexical_parent.is_some() {
                DeclarationSegmentKind::LocalFunction
            } else {
                DeclarationSegmentKind::Function
            },
            false,
            false,
        ),
        "method_declaration" => {
            let constructor = node
                .child_by_field_name("name")
                .and_then(|name| node_text(source, name))
                .is_some_and(php_is_constructor_name);
            (
                if constructor {
                    ProcedureKind::Constructor
                } else {
                    ProcedureKind::Method
                },
                if constructor {
                    DeclarationSegmentKind::Constructor
                } else {
                    DeclarationSegmentKind::Method
                },
                has_direct_named_child(node, "static_modifier"),
                false,
            )
        }
        "anonymous_function" => (
            ProcedureKind::Closure,
            DeclarationSegmentKind::Closure,
            has_direct_named_child(node, "static_modifier"),
            false,
        ),
        "arrow_function" => (
            ProcedureKind::Lambda,
            DeclarationSegmentKind::Lambda,
            has_direct_named_child(node, "static_modifier"),
            true,
        ),
        "property_hook" => {
            let hook_returns = property_hook_name(node)
                .and_then(|name| node_text(source, name))
                .is_some_and(|name| name.eq_ignore_ascii_case("get"));
            (
                ProcedureKind::Accessor,
                DeclarationSegmentKind::Method,
                enclosing_property_is_static(node),
                body.kind() != "compound_statement" && hook_returns,
            )
        }
        _ => return None,
    };
    let is_generator = body_contains_yield(body);
    let dispatch_extensibility = if matches!(
        kind,
        ProcedureKind::Function
            | ProcedureKind::LocalFunction
            | ProcedureKind::Closure
            | ProcedureKind::Lambda
    ) || has_direct_named_child(node, "final_modifier")
        || has_private_visibility(node, source)
        || enclosing_type_closes_dispatch(node)
    {
        DispatchExtensibility::Closed
    } else {
        DispatchExtensibility::Open
    };
    Some((
        kind,
        segment_kind,
        body,
        ProcedureProperties {
            is_async: false,
            is_generator,
            is_static,
            is_synthetic: false,
            invocation: if is_generator {
                ProcedureInvocationKind::Deferred
            } else {
                ProcedureInvocationKind::Immediate
            },
            dispatch_extensibility,
            call_boundary: ProcedureCallBoundary::Direct,
            receiver_binding: Default::default(),
            construction_return: if kind == ProcedureKind::Constructor {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::PreservesAllocation
            } else {
                brokk_bifrost_analysis::analyzer::semantic::ConstructionReturn::MayReplaceAllocation
            },
        },
        returns_value,
    ))
}

fn has_private_visibility(node: Node<'_>, source: &str) -> bool {
    named_children(node).into_iter().any(|child| {
        child.kind() == "visibility_modifier"
            && node_text(source, child).is_some_and(|text| text.eq_ignore_ascii_case("private"))
    })
}

fn enclosing_type_closes_dispatch(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        match parent.kind() {
            "class_declaration" => {
                return has_direct_named_child(parent, "final_modifier");
            }
            // PHP enums and anonymous classes cannot be subclassed, so their
            // methods and constructors have no overriding dispatch arm.
            "enum_declaration" | "anonymous_class" => return true,
            "interface_declaration" | "trait_declaration" => return false,
            _ => node = parent,
        }
    }
    false
}

fn enclosing_trait(mut node: Node<'_>) -> bool {
    while let Some(parent) = node.parent() {
        if parent.kind() == "trait_declaration" {
            return true;
        }
        if matches!(
            parent.kind(),
            "class_declaration" | "interface_declaration" | "enum_declaration"
        ) {
            return false;
        }
        node = parent;
    }
    false
}

fn enclosing_property_is_static(node: Node<'_>) -> bool {
    let mut parent = node.parent();
    while let Some(candidate) = parent {
        if candidate.kind() == "property_declaration" {
            return has_direct_named_child(candidate, "static_modifier");
        }
        parent = candidate.parent();
    }
    false
}

fn property_hook_name(node: Node<'_>) -> Option<Node<'_>> {
    named_children(node)
        .into_iter()
        .find(|child| child.kind() == "name")
}

fn body_contains_yield(body: Node<'_>) -> bool {
    if is_nested_php_declaration_boundary(body) {
        return false;
    }
    brokk_bifrost_analysis::analyzer::tree_walk::body_contains_kind_outside_nested_callables(
        body,
        "yield_expression",
        is_nested_php_declaration_boundary_kind,
    )
}

type PhpLoweringError = ProcedureLoweringError;

type EdgeTarget = ControlTarget;

#[derive(Debug, Clone, Copy)]
enum Work<'tree> {
    Statement {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    StatementList {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
    },
    Expression {
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        /// Destination for a nullsafe dereference that aborts the surrounding
        /// PHP dereference chain. Arguments, subscript indices, and dynamic
        /// member names intentionally start fresh sub-chains.
        chain_short_circuit: Option<ProgramPointId>,
    },
    Condition {
        node: Node<'tree>,
        entry: ProgramPointId,
        when_true: EdgeTarget,
        when_false: EdgeTarget,
        scope: ScopeFrameId,
    },
}

#[derive(Debug, Clone, Copy)]
struct CleanupRegion<'tree> {
    id: CleanupRegionId,
    body: Node<'tree>,
    outer_scope: ScopeFrameId,
}

#[derive(Debug, Clone)]
enum PhpControlKind {
    Loop,
    Switch,
}

#[derive(Debug, Clone)]
struct PhpControlFrame {
    label: Box<str>,
    kind: PhpControlKind,
}

struct LoweringContext<'tree, 'targets> {
    prepared: &'tree PreparedSyntaxTree,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    procedure_targets: &'targets HashMap<usize, &'targets ProcedureSpec<'tree>>,
    rebound_by_reference: &'targets std::collections::HashSet<Box<str>>,
    session: ProcedureLoweringSession<'targets>,
    expression_values: HashMap<usize, ValueId>,
    parameters: HashMap<Box<str>, ValueId>,
    locals: HashMap<Box<str>, LocalBinding>,
    receiver: Option<ValueId>,
    next_control_label: usize,
    cleanups: Vec<CleanupRegion<'tree>>,
    controls: HashMap<ScopeFrameId, Box<[PhpControlFrame]>>,
    /// Every class-like declaration this file states, shared by every
    /// procedure lowered from it.
    classes: &'tree PhpClassInventory,
    /// The class this procedure is written in, which is what `$this` holds.
    enclosing_class: Option<Box<str>>,
    /// What each local name of this procedure holds.
    local_types: HashMap<Box<str>, PhpLocalType>,
    /// The memory-location identity of a property whose declaration this file
    /// does not state, interned once per name per procedure so a store and a
    /// load of the same name still meet.
    field_locators: HashMap<Box<str>, SemanticLocator>,
    /// One value per distinct constant element key, so `$a["k"]` written and
    /// `$a["k"]` read name the same index value.
    constant_index_values: HashMap<Box<str>, ValueId>,
}

#[derive(Debug, Clone, Copy)]
struct LocalBinding {
    declaration_start: usize,
    value: ValueId,
}

fn lower_procedure<'tree, 'targets>(
    prepared: &'tree PreparedSyntaxTree,
    classes: &'tree PhpClassInventory,
    procedure_targets: &'targets HashMap<usize, &'targets ProcedureSpec<'tree>>,
    structural_node_index: Option<&'targets StructuralNodeIndex>,
    spec: &'targets ProcedureSpec<'tree>,
    budget: &SemanticBudget,
    cancellation: &CancellationToken,
) -> Result<(ProcedureSemanticsParts, SemanticWork), PhpLoweringError> {
    let mut parts = ProcedureSemanticsParts::new(
        spec.id,
        spec.locator.clone(),
        spec.kind,
        SourceMappingId::new(0),
        EvidenceId::new(0),
        spec.properties,
    );
    parts.source_range_holes = spec.source_range_holes.clone();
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
    let mut controls = HashMap::default();
    controls.insert(function_scope, Box::default());
    let enclosing_class = enclosing_class_name(prepared.source(), spec.callable);
    let mut local_types = php_local_types(
        prepared,
        classes,
        spec.callable,
        spec.body,
        enclosing_class.as_deref(),
    );
    for (name, _, _) in &spec.captures {
        local_types.remove(name);
    }
    let mut context = LoweringContext {
        prepared,
        structural_node_index,
        procedure_targets,
        rebound_by_reference: &spec.rebound_by_reference,
        session,
        expression_values: HashMap::default(),
        parameters: HashMap::default(),
        locals: HashMap::default(),
        receiver: None,
        next_control_label: 0,
        cleanups: Vec::new(),
        controls,
        classes,
        enclosing_class,
        local_types,
        field_locators: HashMap::default(),
        constant_index_values: HashMap::default(),
    };
    if spec.kind != ProcedureKind::Initializer {
        context.emit_procedure_inputs(
            &mut builder,
            entry,
            spec.callable,
            spec.kind,
            spec.properties,
        )?;
    }
    context.emit_capture_inputs(&mut builder, entry, spec)?;
    context.emit_local_bindings(&mut builder, spec.body)?;

    if spec.owns_recovered_syntax {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unsupported,
            "PHP recovered syntax may omit or reorder file-level executable statements",
        )?;
    }
    if spec.properties.is_generator {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "generator construction, suspension, delegation, send, and resumption are not fully modeled",
        )?;
    }
    if spec.incomplete_captures
        && (spec.lexical_parent.is_some()
            || matches!(
                spec.callable.kind(),
                "arrow_function" | "anonymous_function"
            ))
    {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::Captures,
            SemanticGapKind::Unsupported,
            "PHP closure use-lists, implicit by-value captures, and bound current receivers are not fully modeled",
        )?;
    }
    if enclosing_trait(spec.callable) {
        context.session.record_gap(
            &mut builder,
            entry,
            SemanticGapSubject::Procedure,
            SemanticCapability::DynamicDispatch,
            SemanticGapKind::Unknown,
            "trait composition, conflict resolution, and consuming-class refinement require workspace dispatch evidence",
        )?;
    }

    let body_entry = context.point(&mut builder, spec.body, Vec::new())?;
    let body_work = if matches!(spec.body.kind(), "compound_statement" | "program") {
        Work::Statement {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
        }
    } else if spec.returns_value {
        let implicit_return = context.point(&mut builder, spec.body, Vec::new())?;
        let source = context.expression_value(
            &mut builder,
            spec.body,
            expression_value_kind(prepared.source(), spec.body),
        )?;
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
        context.session.add_target_edge(
            &mut builder,
            implicit_return,
            EdgeTarget::normal(normal_exit),
        )?;
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(implicit_return),
            scope: function_scope,
            chain_short_circuit: None,
        }
    } else {
        Work::Expression {
            node: spec.body,
            entry: body_entry,
            next: EdgeTarget::normal(normal_exit),
            scope: function_scope,
            chain_short_circuit: None,
        }
    };
    context
        .session
        .add_target_edge(&mut builder, entry, EdgeTarget::normal(body_entry))?;

    drive_and_finish_procedure(
        builder,
        [body_work],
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
    type Error = PhpLoweringError;

    fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
        &mut self.session
    }

    fn derived_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<ValueId>, PhpLoweringError> {
        self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )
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
    ) -> Result<(), PhpLoweringError> {
        self.schedule_expressions(builder, entry, operands, next, scope, stack)
    }
}

impl<'tree, 'targets> LoweringContext<'tree, 'targets> {
    fn emit_procedure_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        callable: Node<'tree>,
        procedure_kind: ProcedureKind,
        properties: ProcedureProperties,
    ) -> Result<(), PhpLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(PhpLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let layout = formal_parameter_slots_for_owner_with_nodes(
            Language::Php,
            callable,
            self.prepared.source(),
        );
        if self.session.cancellation().is_cancelled() {
            return Err(PhpLoweringError::Cancelled(Box::new(
                builder.prospective_work(),
            )));
        }
        let slots = match layout {
            Some(slots) => slots,
            None => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Procedure,
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unknown,
                    "PHP callable formal parameter layout is unavailable",
                )?;
                Vec::new()
            }
        };
        let mut ordinal = 0_u32;
        for (slot, declaration) in slots {
            if self.session.cancellation().is_cancelled() {
                return Err(PhpLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            let identity = self
                .structural_node_index
                .and_then(|index| index.identity(declaration));
            let metadata =
                self.session
                    .add_node_mapping_with_ast_identity(builder, declaration, identity)?;
            let parameter_name = slot
                .unique_name()
                .map(normalize_php_name)
                .filter(|name| !name.is_empty())
                .map(Box::<str>::from);
            let passing_mode = slot.passing_mode;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Parameter {
                    ordinal,
                    multiplicity: formal_multiplicity(slot.variadic),
                    name: parameter_name,
                    passing_mode,
                },
            )?;
            if slot.default_range.is_some() && slot.variadic.is_none() {
                let default = declaration
                    .child_by_field_name("default_value")
                    .expect("a PHP formal default range names its default_value field");
                // PHP limits a default to a constant expression, so the value
                // an omitted formal receives is the same on every call and the
                // shared call binder can select it as a saved default. A `new`
                // initializer (PHP 8.1) is the exception: it allocates a fresh
                // object per call, which a saved definition-time value would
                // alias, so that formal stays unbound and the call stays open.
                let mut allocates = false;
                walk_named_tree_preorder(default, true, |node| {
                    if node.kind() == "object_creation_expression" {
                        allocates = true;
                        WalkControl::Break
                    } else {
                        WalkControl::Continue
                    }
                });
                if !allocates {
                    let metadata = self.session.add_value_mapping(builder, default)?;
                    self.session.add_value_with_metadata(
                        builder,
                        metadata,
                        SemanticValueKind::DefaultArgument { ordinal },
                    )?;
                }
            }
            ordinal = ordinal
                .checked_add(1)
                .ok_or_else(|| PhpLoweringError::Invalid("too many PHP parameters".into()))?;
            for name in slot.names {
                let name = normalize_php_name(&name);
                if !name.is_empty() {
                    self.parameters.insert(name.into(), value);
                }
            }
            if slot.variadic.is_some() || has_direct_named_child(declaration, "reference_modifier")
            {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Value(value),
                    SemanticCapability::ParameterFlow,
                    SemanticGapKind::Unsupported,
                    "PHP variadic expansion and by-reference parameter aliasing are not fully modeled",
                )?;
            }
        }

        if !properties.is_static
            && matches!(
                procedure_kind,
                ProcedureKind::Method | ProcedureKind::Constructor | ProcedureKind::Accessor
            )
        {
            let metadata = self.session.add_value_mapping(builder, callable)?;
            let receiver = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Receiver {
                    dispatch: true,
                    mode: Default::default(),
                },
            )?;
            self.receiver = Some(receiver);
            self.parameters.insert("this".into(), receiver);
        }
        Ok(())
    }

    fn emit_capture_inputs(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        spec: &ProcedureSpec<'tree>,
    ) -> Result<(), PhpLoweringError> {
        let Some(parent) = spec.lexical_parent else {
            return Ok(());
        };
        for (index, (name, reference, is_reference)) in spec.captures.iter().enumerate() {
            let metadata = self.session.add_value_mapping(builder, *reference)?;
            let value = self.session.add_value_with_metadata(
                builder,
                metadata,
                SemanticValueKind::Local,
            )?;
            let location = self.session.add_memory_location(
                builder,
                entry,
                MemoryLocationKind::Capture {
                    lexical_parent: parent,
                    binding: Some(value),
                },
            )?;
            let expected = lexical_capture_destination(false, index, "php")?;
            if location != expected {
                return Err(PhpLoweringError::Invalid(format!(
                    "PHP capture destination must be {expected}, allocated {location}"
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
            self.locals.insert(
                name.clone(),
                LocalBinding {
                    declaration_start: reference.start_byte(),
                    value,
                },
            );
            if *is_reference {
                self.session.add_gap_with_impacts_and_discharge(
                    builder,
                    entry,
                    SemanticGapSubject::Value(value),
                    SemanticCapability::Captures,
                    SemanticGapImpacts::NONE,
                    SemanticGapKind::Unsupported,
                    SemanticGapDischarge::RebindAtCallOrSuspension,
                    "a PHP by-reference capture may be rebound by another callable",
                )?;
            }
        }
        Ok(())
    }

    fn emit_local_bindings(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        body: Node<'tree>,
    ) -> Result<(), PhpLoweringError> {
        try_walk_named_tree_preorder(body, true, |node| {
            if self.session.cancellation().is_cancelled() {
                return Err(PhpLoweringError::Cancelled(Box::new(
                    builder.prospective_work(),
                )));
            }
            if node.id() != body.id() && is_nested_php_declaration_boundary(node) {
                return Ok(WalkControl::SkipChildren);
            }
            // A `foreach` clause binds its targets exactly as an assignment
            // does, and the loop body reads them, so they are locals of this
            // procedure too.
            let bound = if node.kind() == "foreach_statement" {
                php_foreach_targets(node).0
            } else if node.kind() == "catch_clause" {
                node.child_by_field_name("name")
                    .filter(|name| name.kind() == "variable_name")
                    .into_iter()
                    .collect()
            } else if node.kind() == "assignment_expression" {
                node.child_by_field_name("left")
                    .filter(|left| left.kind() == "variable_name")
                    .into_iter()
                    .collect()
            } else {
                Vec::new()
            };
            for left in bound {
                let name = php_variable_name(self.prepared.source(), left);
                if name.is_empty()
                    || name == "this"
                    || self.parameters.contains_key(name)
                    || self.locals.contains_key(name)
                {
                    continue;
                }
                let metadata = self.session.add_value_mapping(builder, left)?;
                let value = self.session.add_value_with_metadata(
                    builder,
                    metadata,
                    SemanticValueKind::Local,
                )?;
                self.locals.insert(
                    name.into(),
                    LocalBinding {
                        declaration_start: left.start_byte(),
                        value,
                    },
                );
            }
            Ok(WalkControl::Continue)
        })
    }

    fn binding_value(&self, name: &str) -> Option<(ValueId, ValueFlowKind)> {
        resolve_binding_value(
            self.locals.get(name).map(|binding| binding.value),
            self.parameters.get(name).copied(),
            self.receiver,
        )
    }

    fn local_declaration_value(&self, name: &str, start_byte: usize) -> Option<ValueId> {
        brokk_bifrost_analysis::analyzer::common::local_value_for_declaration(
            self.locals
                .get(name)
                .iter()
                .map(|binding| (binding.declaration_start, binding.value)),
            start_byte,
        )
    }

    fn expression_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        kind: SemanticValueKind,
    ) -> Result<ValueId, PhpLoweringError> {
        self.session.cached_node_value(
            builder,
            &mut self.expression_values,
            node,
            kind,
            |session, builder, node| session.add_value_mapping(builder, node),
        )
    }

    fn emit_lexical_input_flow(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        target: ValueId,
    ) -> Result<(), PhpLoweringError> {
        if node.kind() != "variable_name" {
            return Ok(());
        }
        let name = php_variable_name(self.prepared.source(), node);
        let Some((source, kind)) = self.binding_value(name) else {
            return Ok(());
        };
        self.session
            .append_value_flow_if_distinct(builder, point, kind, source, target)?;
        Ok(())
    }

    fn implicit_closure_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
    ) -> Result<ProgramPointId, PhpLoweringError> {
        let boundary = self.point(builder, node, Vec::new())?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(boundary))?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unsupported,
            "PHP may run a by-reference closure implicitly before this read",
        )?;
        let read = self.point(builder, node, Vec::new())?;
        self.session
            .add_target_edge(builder, boundary, EdgeTarget::normal(read))?;
        Ok(read)
    }

    fn leaf_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), PhpLoweringError> {
        if node.kind() == "variable_name"
            && php_variable_name(self.prepared.source(), node).eq_ignore_ascii_case("GLOBALS")
        {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unknown,
                "$GLOBALS exposes procedure state through the global symbol table",
            )?;
        }
        let value = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let read_point = if node.kind() == "variable_name"
            && self
                .rebound_by_reference
                .contains(php_variable_name(self.prepared.source(), node))
        {
            self.implicit_closure_boundary(builder, node, entry)?
        } else {
            entry
        };
        self.emit_lexical_input_flow(builder, node, read_point, value)?;
        self.session.add_target_edge(builder, read_point, next)
    }

    #[allow(clippy::too_many_arguments)]
    fn assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let left = required_field(node, "left")?;
        let right = required_field(node, "right")?;
        let terminal = self.point(builder, node, Vec::new())?;
        let value = self.expression_value(
            builder,
            right,
            expression_value_kind(self.prepared.source(), right),
        )?;
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        self.session
            .append_language_defined_value_flows(builder, terminal, [value], result)?;
        if left.kind() == "variable_name" {
            let name = php_variable_name(self.prepared.source(), left);
            let target = self
                .local_declaration_value(name, left.start_byte())
                .or_else(|| self.binding_value(name).map(|(value, _)| value));
            if let Some(target) = target {
                self.append_effect(
                    builder,
                    terminal,
                    SemanticEffect::Assignment { target, value },
                )?;
                // Boolean short-circuit results do not yet have value joins,
                // including when nested in another value-forwarding join.
                let opaque_join = php_contains_opaque_boolean_join(right)?;
                if opaque_join {
                    let children = runtime_expression_children(node);
                    self.note_unspecified_evaluation_order(builder, terminal, node, &children)?;
                    self.add_magic_dispatch_gaps(
                        builder,
                        terminal,
                        "branching expression assignment",
                    )?;
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Value(target),
                        SemanticCapability::Values,
                        SemanticGapKind::Unknown,
                        "PHP boolean value joins are not yet lowered into explicit alternatives",
                    )?;
                }
            } else {
                self.session.record_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unknown,
                    "dynamic or unbound PHP assignment target is not represented as a stable local",
                )?;
            }
            self.session.add_target_edge(builder, terminal, next)?;
            return self.schedule_expressions(
                builder,
                entry,
                &[right],
                EdgeTarget::normal(terminal),
                scope,
                stack,
            );
        }

        if let Some(place) = php_place(left) {
            let evaluations = self.emit_memory_store(builder, terminal, &place, value, right)?;
            self.session.add_target_edge(builder, terminal, next)?;
            return self.schedule_expressions(
                builder,
                entry,
                &evaluations,
                EdgeTarget::normal(terminal),
                scope,
                stack,
            );
        }

        self.add_magic_dispatch_gaps(builder, terminal, "property or indexed assignment")?;
        self.session.record_gap(
            builder,
            terminal,
            SemanticGapSubject::Point,
            SemanticCapability::Assignments,
            SemanticGapKind::Unsupported,
            php_declined_assignment_detail(left),
        )?;
        self.session.add_target_edge(builder, terminal, next)?;
        let children = runtime_expression_children(node);
        self.schedule_expressions(
            builder,
            entry,
            &children,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    fn step(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        work: Work<'tree>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        if self.session.cancellation().is_cancelled() {
            return Err(PhpLoweringError::Cancelled(Box::default()));
        }
        match work {
            Work::Statement {
                node,
                entry,
                next,
                scope,
            } => {
                self.session.record_statement_entry(builder, node, entry)?;
                self.statement(builder, node, entry, next, scope, stack)
            }
            Work::StatementList {
                node,
                entry,
                next,
                scope,
            } => {
                let bodies = children_by_field_name(node, "body");
                self.schedule_statements(builder, entry, &bodies, next, scope, stack)
            }
            Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit,
            } => self.expression(
                builder,
                node,
                entry,
                next,
                scope,
                chain_short_circuit,
                stack,
            ),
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
    ) -> Result<(), PhpLoweringError> {
        // A folded literal keeps exactly one arm, so an `if (false)` body is
        // never reachable. Recording the guard is what keeps the fold legible:
        // after it, nothing else in the frozen artifact says the branch was
        // constant (#2443).
        if let Some(value) = php_folded_boolean_constant(self.prepared.source(), node) {
            self.session
                .fold_constant_condition(builder, entry, value, when_true, when_false)?;
            return Ok(());
        }
        // A negated guard is the same guard with its outcome swapped rather
        // than a decision of its own, so `!` is peeled instead of minting a
        // decision point that tests the negation's own value.
        if let Some(operand) = php_logical_not_operand(node) {
            stack.push(Work::Condition {
                node: operand,
                entry,
                when_true: when_false,
                when_false: when_true,
                scope,
            });
            return Ok(());
        }
        match (node.kind(), php_short_circuit_operator(node)) {
            ("binary_expression", Some(operator @ ("&&" | "and" | "||" | "or"))) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let kind = match operator {
                    "&&" | "and" => ShortCircuitKind::And,
                    "||" | "or" => ShortCircuitKind::Or,
                    _ => unreachable!("the match arm selects PHP boolean operators"),
                };
                schedule_short_circuit_condition(
                    stack,
                    kind,
                    (left, entry),
                    (right, right_entry),
                    when_true,
                    when_false,
                    scope,
                    |node, entry, when_true, when_false, scope| Work::Condition {
                        node,
                        entry,
                        when_true,
                        when_false,
                        scope,
                    },
                );
                Ok(())
            }
            ("binary_expression", Some("??")) => {
                let left = required_field(node, "left")?;
                let right = required_field(node, "right")?;
                let (when_true, when_false) = self.condition_value_exits(
                    builder,
                    node,
                    [left, right],
                    when_true,
                    when_false,
                )?;
                let right_entry = self.point(builder, right, Vec::new())?;
                let nullish_decision = self.point(builder, left, Vec::new())?;
                let nonnull_truthiness = self.point(builder, left, Vec::new())?;
                self.session.add_target_edge(
                    builder,
                    nullish_decision,
                    EdgeTarget::conditional_true(nonnull_truthiness),
                )?;
                self.session.add_target_edge(
                    builder,
                    nullish_decision,
                    EdgeTarget::conditional_false(right_entry),
                )?;
                self.session
                    .add_target_edge(builder, nonnull_truthiness, when_true)?;
                self.session
                    .add_target_edge(builder, nonnull_truthiness, when_false)?;
                stack.push(Work::Condition {
                    node: right,
                    entry: right_entry,
                    when_true,
                    when_false,
                    scope,
                });
                stack.push(Work::Expression {
                    node: left,
                    entry,
                    next: EdgeTarget::normal(nullish_decision),
                    scope,
                    chain_short_circuit: None,
                });
                Ok(())
            }
            ("conditional_expression", _) => {
                let condition = required_field(node, "condition")?;
                let body = node.child_by_field_name("body");
                let alternative = required_field(node, "alternative")?;
                let (when_true, when_false) = self.condition_value_exits(
                    builder,
                    node,
                    [body.unwrap_or(condition), alternative],
                    when_true,
                    when_false,
                )?;
                let body_entry = body
                    .map(|body| self.point(builder, body, Vec::new()))
                    .transpose()?;
                let alternative_entry = self.point(builder, alternative, Vec::new())?;
                stack.push(Work::Condition {
                    node: alternative,
                    entry: alternative_entry,
                    when_true,
                    when_false,
                    scope,
                });
                if let (Some(body), Some(body_entry)) = (body, body_entry) {
                    stack.push(Work::Condition {
                        node: body,
                        entry: body_entry,
                        when_true,
                        when_false,
                        scope,
                    });
                }
                stack.push(Work::Condition {
                    node: condition,
                    entry,
                    when_true: EdgeTarget::conditional_true(body_entry.unwrap_or(when_true.point)),
                    when_false: EdgeTarget::conditional_false(alternative_entry),
                    scope,
                });
                Ok(())
            }
            ("parenthesized_expression" | "error_suppression_expression", _) => {
                let value =
                    first_runtime_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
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
                let decision = self.point(builder, node, Vec::new())?;
                self.session.add_target_edge(builder, decision, when_true)?;
                self.session
                    .add_target_edge(builder, decision, when_false)?;
                let (predicate, subject) = match self.normalize_condition(builder, node)? {
                    Some(normalized) => normalized,
                    None => (
                        GuardPredicate::Opaque {
                            digest: GuardConditionDigest::from_syntax_kind(node.kind()),
                        },
                        // The condition's own value is the one thing an opaque
                        // guard can honestly name: the decision tested it,
                        // whatever it means.
                        Some(self.expression_value(
                            builder,
                            node,
                            expression_value_kind(self.prepared.source(), node),
                        )?),
                    ),
                };
                self.session.add_guard_for_targets(
                    builder,
                    decision,
                    predicate,
                    subject,
                    Some(when_true),
                    Some(when_false),
                )?;
                stack.push(Work::Expression {
                    node,
                    entry,
                    next: EdgeTarget::normal(decision),
                    scope,
                    chain_short_circuit: None,
                });
                Ok(())
            }
        }
    }

    // A value-producing condition may itself be the returned operand of an
    // enclosing Elvis expression. Preserve its value on either truth exit.
    fn condition_value_exits(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        operands: [Node<'tree>; 2],
        when_true: EdgeTarget,
        when_false: EdgeTarget,
    ) -> Result<(EdgeTarget, EdgeTarget), PhpLoweringError> {
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let operands = operands
            .into_iter()
            .map(|operand| {
                // Condition-position parentheses have no value exit: adding
                // points changes guard and branch relations for if and while.
                let operand = peel_php_condition_parentheses(operand);
                self.expression_value(
                    builder,
                    operand,
                    expression_value_kind(self.prepared.source(), operand),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        let mut exits = Vec::new();
        for target in [when_true, when_false] {
            let point = self.point(builder, node, Vec::new())?;
            self.session.append_language_defined_value_flows(
                builder,
                point,
                operands.clone(),
                result,
            )?;
            self.session.add_target_edge(builder, point, target)?;
            exits.push(EdgeTarget {
                point,
                kind: target.kind,
            });
        }
        Ok((exits[0], exits[1]))
    }

    /// Normalize the PHP conditions whose built-in scalar behavior is exact.
    /// A dynamic variable is admitted only through its exact local or
    /// parameter binding; the scalar state then keeps the guard open unless
    /// every reaching write is a supported integer or Boolean fact.
    fn normalize_condition(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<(GuardPredicate, Option<ValueId>)>, PhpLoweringError> {
        let source = self.prepared.source();
        let mut cursor = node;
        let mut negated = false;
        loop {
            match cursor.kind() {
                "parenthesized_expression" | "error_suppression_expression" => {
                    let Some(inner) = first_runtime_named_child(cursor) else {
                        return Ok(None);
                    };
                    cursor = inner;
                }
                "unary_op_expression" if php_logical_not_operand(cursor).is_some() => {
                    negated = !negated;
                    cursor = php_logical_not_operand(cursor)
                        .expect("logical-not operand was checked above");
                }
                _ => break,
            }
        }
        if let Some(value) = php_boolean_literal_value(source, cursor) {
            return Ok(Some((
                GuardPredicate::ConstantBoolean {
                    value: value != negated,
                },
                None,
            )));
        }
        if self.php_condition_binding(cursor).is_some() {
            let value =
                self.expression_value(builder, cursor, expression_value_kind(source, cursor))?;
            return Ok(Some((GuardPredicate::Truthy { value }, Some(value))));
        }
        if cursor.kind() != "binary_expression" {
            return Ok(None);
        }
        let (Some(operator), Some(left), Some(right)) = (
            cursor.child_by_field_name("operator"),
            cursor.child_by_field_name("left"),
            cursor.child_by_field_name("right"),
        ) else {
            return Ok(None);
        };
        let left = peel_php_condition_parentheses(left);
        let right = peel_php_condition_parentheses(right);
        let left_binding = self.php_condition_binding(left);
        let right_binding = self.php_condition_binding(right);
        let left_null = php_scalar_literal_value_kind(source, left)
            .is_some_and(|kind| matches!(kind, SemanticValueKind::Null));
        let right_null = php_scalar_literal_value_kind(source, right)
            .is_some_and(|kind| matches!(kind, SemanticValueKind::Null));
        let left_integer = php_scalar_literal_value_kind(source, left)
            .is_some_and(|kind| matches!(kind, SemanticValueKind::SignedInteger(_)));
        let right_integer = php_scalar_literal_value_kind(source, right)
            .is_some_and(|kind| matches!(kind, SemanticValueKind::SignedInteger(_)));
        let (subject_node, constant, reversed, null_comparison) =
            match (left_binding, right_binding) {
                (Some(_), None) if right_null => (left, right, false, true),
                (None, Some(_)) if left_null => (right, left, true, true),
                (Some(_), None) if right_integer => (left, right, false, false),
                (None, Some(_)) if left_integer => (right, left, true, false),
                _ => return Ok(None),
            };
        let Some(subject_value) = self.php_condition_binding(subject_node) else {
            return Ok(None);
        };
        let subject = self.expression_value(
            builder,
            subject_node,
            expression_value_kind(source, subject_node),
        )?;
        let constant =
            self.expression_value(builder, constant, expression_value_kind(source, constant))?;
        let operator = operator.kind();
        if null_comparison {
            let null_on_true = match operator {
                "===" => true,
                "!==" => false,
                _ => return Ok(None),
            };
            let normalized = Some((
                GuardPredicate::NullComparison {
                    null_on_true: if negated { !null_on_true } else { null_on_true },
                },
                Some(subject),
            ));
            return Ok(normalized);
        }
        let predicate = match operator {
            "<" | "<=" | ">" | ">=" => {
                let relation = IntegerComparison::from_operator(operator)
                    .expect("ordered operator was matched");
                let relation = if reversed {
                    relation.reverse()
                } else {
                    relation
                };
                GuardPredicate::OrderedIntegerComparison {
                    relation: if negated { relation.negate() } else { relation },
                    constant,
                }
            }
            "==" | "!=" | "===" | "!==" => GuardPredicate::ConstantEquality {
                negated: (matches!(operator, "!=" | "!==")) != negated,
                constant,
            },
            _ => return Ok(None),
        };
        debug_assert_eq!(
            self.php_condition_binding(subject_node),
            Some(subject_value)
        );
        Ok(Some((predicate, Some(subject))))
    }

    fn php_condition_binding(&self, node: Node<'tree>) -> Option<ValueId> {
        if node.kind() != "variable_name" {
            return None;
        }
        let name = php_variable_name(self.prepared.source(), node);
        let (value, flow) = self.binding_value(name)?;
        matches!(flow, ValueFlowKind::Local | ValueFlowKind::Parameter).then_some(value)
    }

    #[allow(clippy::too_many_arguments)]
    fn statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        match node.kind() {
            "program" => {
                let cancellation = self.session.cancellation();
                let builder = std::cell::RefCell::new(builder);
                let mut children = Vec::new();
                let mut entries = Vec::new();
                visit_php_top_level_executable_statements(
                    node,
                    || {
                        brokk_bifrost_semantic::analyzer::semantic::lowering::charge_lowering_traversal_step(
                            &mut builder.borrow_mut(),
                            cancellation,
                        )
                    },
                    |child| {
                        entries.push(self.point(&mut builder.borrow_mut(), child, Vec::new())?);
                        children.push(child);
                        Ok(true)
                    },
                )?;
                let builder = builder.into_inner();
                self.schedule_statements_with_entries(
                    builder, entry, &children, &entries, next, scope, stack,
                )
            }
            "compound_statement" | "colon_block" => {
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| is_statement_or_error(*child))
                    .collect::<Vec<_>>();
                self.schedule_statements(builder, entry, &children, next, scope, stack)
            }
            "expression_statement" => {
                let expressions = named_children(node);
                self.schedule_expressions(builder, entry, &expressions, next, scope, stack)
            }
            "return_statement" => self.return_statement(builder, node, entry, scope, stack),
            "break_statement" | "continue_statement" => {
                self.break_or_continue(builder, node, entry, scope, stack)
            }
            "if_statement" => self.if_statement(builder, node, entry, next, scope, stack),
            "while_statement" => self.while_statement(builder, node, entry, next, scope, stack),
            "do_statement" => self.do_statement(builder, node, entry, next, scope, stack),
            "for_statement" => self.for_statement(builder, node, entry, next, scope, stack),
            "foreach_statement" => self.foreach_statement(builder, node, entry, next, scope, stack),
            "switch_statement" => self.switch_statement(builder, node, entry, next, scope, stack),
            "try_statement" => self.try_statement(builder, node, entry, next, scope, stack),
            "exit_statement" => self.exit_boundary(builder, node, entry, scope, stack),
            "goto_statement" => self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unsupported,
                "goto label resolution and non-local transfer are not lowered",
            ),
            "named_label_statement" => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NonLocalControl,
                    SemanticGapKind::Unsupported,
                    "label reachability from goto is not lowered",
                )?;
                self.session.add_target_edge(builder, entry, next)
            }
            "echo_statement" | "unset_statement" => {
                let boundary = self.point(builder, node, Vec::new())?;
                if node.kind() == "unset_statement" {
                    for (capability, detail) in [
                        (
                            SemanticCapability::ResourceManagement,
                            "unset and destructor/resource lifetime effects are not lowered",
                        ),
                        (
                            SemanticCapability::Calls,
                            "magic __unset dispatch is not represented as a fabricated call site",
                        ),
                        (
                            SemanticCapability::ExceptionalControlFlow,
                            "magic __unset and operand failures are not lowered",
                        ),
                    ] {
                        self.session.record_gap(
                            builder,
                            boundary,
                            SemanticGapSubject::Point,
                            capability,
                            SemanticGapKind::Unknown,
                            detail,
                        )?;
                    }
                }
                self.session.add_target_edge(builder, boundary, next)?;
                let expressions = runtime_expression_children(node);
                self.schedule_expressions(
                    builder,
                    entry,
                    &expressions,
                    EdgeTarget::normal(boundary),
                    scope,
                    stack,
                )
            }
            "global_declaration" | "static_variable_declaration" => {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Assignments,
                    SemanticGapKind::Unsupported,
                    if node.kind() == "global_declaration" {
                        "PHP global declarations alias procedure bindings to global storage"
                    } else {
                        "PHP static locals retain storage across procedure activations"
                    },
                )?;
                let initializers = declaration_initializers(node);
                self.schedule_expressions(builder, entry, &initializers, next, scope, stack)
            }
            "const_declaration" | "property_declaration" => {
                let initializers = declaration_initializers(node);
                self.schedule_expressions(builder, entry, &initializers, next, scope, stack)
            }
            "function_static_declaration" => {
                self.function_static_declaration(builder, node, entry, next, scope, stack)
            }
            "declare_statement" => self.declare_statement(builder, node, entry, next, scope, stack),
            "function_definition" => self.function_definition_statement(builder, entry, next),
            "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration" => self.declaration_boundary(builder, entry, next),
            "namespace_definition" if node.has_error() => {
                self.unhandled_control_syntax(builder, node, entry)?;
                self.session.add_target_edge(builder, entry, next)
            }
            "empty_statement" | "namespace_use_declaration" if node.has_error() => {
                self.unhandled_control_syntax(builder, node, entry)
            }
            "namespace_definition" => {
                if let Some(body) = node.child_by_field_name("body") {
                    stack.push(Work::Statement {
                        node: body,
                        entry,
                        next,
                        scope,
                    });
                    Ok(())
                } else {
                    self.session.add_target_edge(builder, entry, next)
                }
            }
            "empty_statement" | "namespace_use_declaration" => {
                self.session.add_target_edge(builder, entry, next)
            }
            _ => self.unhandled_control_syntax(builder, node, entry),
        }
    }

    fn return_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let values = runtime_expression_children(node);
        let terminal = if values.is_empty() {
            entry
        } else {
            self.point(builder, node, Vec::new())?
        };
        let value = if let [returned] = values.as_slice() {
            let source = self.expression_value(
                builder,
                *returned,
                expression_value_kind(self.prepared.source(), *returned),
            )?;
            let target = self.value(builder, terminal, SemanticValueKind::Return)?;
            self.append_effect(
                builder,
                terminal,
                SemanticEffect::ValueFlow {
                    kind: ValueFlowKind::Return,
                    source,
                    target,
                },
            )?;
            Some(target)
        } else {
            None
        };
        if values.len() > 1 {
            self.session.record_gap(
                builder,
                terminal,
                SemanticGapSubject::Point,
                SemanticCapability::ReturnFlow,
                SemanticGapKind::Unsupported,
                "PHP return statement contained an unexpected multi-expression value shape",
            )?;
        }
        self.append_effect(builder, terminal, SemanticEffect::ProcedureReturn { value })?;
        self.abrupt(
            builder,
            terminal,
            scope,
            CompletionKind::Return,
            None,
            stack,
        )?;
        if values.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &values,
                EdgeTarget::normal(terminal),
                scope,
                stack,
            )
        }
    }

    fn throw_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let values = runtime_expression_children(node);
        let terminal = if values.is_empty() {
            entry
        } else {
            self.point(builder, node, Vec::new())?
        };
        let value = (!values.is_empty())
            .then(|| self.value(builder, terminal, SemanticValueKind::Exception))
            .transpose()?;
        self.append_effect(builder, terminal, SemanticEffect::Throw { value })?;
        self.abrupt(builder, terminal, scope, CompletionKind::Throw, None, stack)?;
        if values.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &values,
                EdgeTarget::normal(terminal),
                scope,
                stack,
            )
        }
    }

    fn break_or_continue(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let requested = if node.kind() == "break_statement" {
            CompletionKind::Break
        } else {
            CompletionKind::Continue
        };
        let level = if let Some(level_node) = first_runtime_named_child(node) {
            let Some(level) = node_text(self.prepared.source(), level_node)
                .and_then(|text| text.parse::<usize>().ok())
            else {
                return self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::NonLocalControl,
                    SemanticGapKind::Unsupported,
                    "dynamic or non-decimal break/continue levels are not lowered",
                );
            };
            level
        } else {
            1
        };
        if level == 0 {
            return self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unsupported,
                "zero break/continue level is invalid and has no represented transfer",
            );
        }
        let Some(frame) = self
            .controls
            .get(&scope)
            .and_then(|frames| frames.iter().rev().nth(level - 1))
            .cloned()
        else {
            return self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::NonLocalControl,
                SemanticGapKind::Unsupported,
                "break/continue level exceeds represented loop and switch nesting",
            );
        };
        let completion = match (requested, frame.kind) {
            (CompletionKind::Continue, PhpControlKind::Switch) => CompletionKind::Break,
            _ => requested,
        };
        self.abrupt(builder, entry, scope, completion, Some(&frame.label), stack)
    }

    fn function_definition_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), PhpLoweringError> {
        self.record_declaration_boundary(
            builder,
            entry,
            next,
            "conditional function declaration timing and redeclaration behavior require runtime context",
            "conditional function redeclaration failures are not lowered",
        )
    }

    fn record_declaration_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        next: EdgeTarget,
        deferred_detail: &'static str,
        exceptional_detail: &'static str,
    ) -> Result<(), PhpLoweringError> {
        self.session.record_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::DeferredExecution,
            SemanticGapKind::Unknown,
            deferred_detail,
        )?;
        self.session.record_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            exceptional_detail,
        )?;
        self.session.add_target_edge(builder, entry, next)
    }

    #[allow(clippy::too_many_arguments)]
    fn function_static_declaration(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let initializers = declaration_initializers(node);
        if initializers.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        self.session.record_gap(
            builder,
            entry,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unknown,
            "function-static initializers execute only on first initialization; both initialized and uninitialized states are represented",
        )?;
        let first = self.point(builder, initializers[0], Vec::new())?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::conditional_true(first))?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::conditional_false(next.point))?;
        self.schedule_expressions_from_first(builder, first, &initializers, next, scope, stack)
    }

    #[allow(clippy::too_many_arguments)]
    fn declare_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let statements = named_children(node)
            .into_iter()
            .filter(|child| is_statement_or_error(*child))
            .collect::<Vec<_>>();
        let directives = named_children(node)
            .into_iter()
            .filter(|child| child.kind() == "declare_directive")
            .collect::<Vec<_>>();
        let encoding_only = !node.has_error()
            && !directives.is_empty()
            && directives.into_iter().all(|directive| {
                directive
                    .child(0)
                    .is_some_and(|name| name.kind() == "encoding")
            });
        if !(php_declare_compile_time_only(node)
            || php_declare_has_block_body(node) && encoding_only)
        {
            for (capability, detail) in [
                (
                    SemanticCapability::NormalControlFlow,
                    "declare directive scope and tick scheduling require runtime/configuration refinement",
                ),
                (
                    SemanticCapability::Calls,
                    "tick callbacks introduced by declare are not represented as fabricated call sites",
                ),
                (
                    SemanticCapability::ExceptionalControlFlow,
                    "tick callback failures and directive-specific runtime errors are not lowered",
                ),
            ] {
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    capability,
                    SemanticGapKind::Unknown,
                    detail,
                )?;
            }
        }
        self.schedule_statements(builder, entry, &statements, next, scope, stack)
    }

    fn declaration_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), PhpLoweringError> {
        self.record_declaration_boundary(
            builder,
            entry,
            next,
            "conditional type declaration and registration timing require runtime context",
            "type declaration, trait composition, and redeclaration failures are not lowered",
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn if_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let alternatives = children_by_field_name(node, "alternative");
        let mut conditional_arms = vec![(condition, body, entry)];
        let mut final_alternative = None;
        for alternative in alternatives {
            match alternative.kind() {
                "else_if_clause" => {
                    let condition = required_field(alternative, "condition")?;
                    let body = required_field(alternative, "body")?;
                    let condition_entry = self.point(builder, condition, Vec::new())?;
                    conditional_arms.push((condition, body, condition_entry));
                }
                "else_clause" => {
                    final_alternative = Some(required_field(alternative, "body")?);
                }
                _ => {}
            }
        }

        let alternative_entry = final_alternative
            .map(|alternative| self.point(builder, alternative, Vec::new()))
            .transpose()?;
        if let (Some(alternative), Some(alternative_entry)) = (final_alternative, alternative_entry)
        {
            stack.push(Work::Statement {
                node: alternative,
                entry: alternative_entry,
                next,
                scope,
            });
        }

        let body_entries = conditional_arms
            .iter()
            .map(|(_, body, _)| self.point(builder, *body, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        for (index, ((condition, body, condition_entry), body_entry)) in
            conditional_arms.iter().zip(&body_entries).enumerate().rev()
        {
            let false_target =
                brokk_bifrost_semantic::analyzer::semantic::lowering::conditional_false_target(
                    conditional_arms.get(index + 1).map(|(_, _, entry)| *entry),
                    alternative_entry,
                    next,
                );
            stack.push(Work::Statement {
                node: *body,
                entry: *body_entry,
                next,
                scope,
            });
            stack.push(Work::Condition {
                node: *condition,
                entry: *condition_entry,
                when_true: EdgeTarget::conditional_true(*body_entry),
                when_false: false_target,
                scope,
            });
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
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let condition_entry = self.point(builder, condition, Vec::new())?;
        let body_entry = self.point(builder, body, Vec::new())?;
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let label = self.next_control_label();
        let loop_scope = schedule_loop_flow(
            builder,
            &self.session,
            entry,
            next,
            scope,
            Some(label.clone()),
            &[],
            Some((condition, condition_entry)),
            condition_entry,
            EdgeTarget::normal(condition_entry),
            (body, body_entry),
            &[],
            stack,
            |node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit: None,
            },
            |node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit: None,
            },
            |node, entry, next, scope| Work::Statement {
                node,
                entry,
                next,
                scope,
            },
            |node, entry, when_true, when_false, scope| Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            },
        )?;
        self.extend_controls(
            scope,
            loop_scope,
            PhpControlFrame {
                label,
                kind: PhpControlKind::Loop,
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn do_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = required_field(node, "body")?;
        let condition_entry = self.point(builder, condition, Vec::new())?;
        let body_entry = self.point(builder, body, Vec::new())?;
        self.session
            .record_loop_site(builder, node, body_entry, body_entry)?;
        let loop_scope = self.push_loop_scope(
            builder,
            scope,
            next,
            condition_entry,
            ControlEdgeKind::Normal,
        )?;
        stack.push(Work::Condition {
            node: condition,
            entry: condition_entry,
            when_true: EdgeTarget::loop_back(body_entry),
            when_false: EdgeTarget::conditional_false(next.point),
            scope: loop_scope,
        });
        stack.push(Work::Statement {
            node: body,
            entry: body_entry,
            next: EdgeTarget::normal(condition_entry),
            scope: loop_scope,
        });
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(body_entry))?;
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
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let bodies = children_by_field_name(node, "body");
        let initializer = node.child_by_field_name("initialize");
        let condition = node.child_by_field_name("condition");
        let update = node.child_by_field_name("update");
        let condition_entry = match condition {
            Some(condition) => self.point(builder, condition, Vec::new())?,
            None => self.point(builder, node, Vec::new())?,
        };
        let body_anchor = if let [body] = bodies.as_slice() {
            *body
        } else {
            node
        };
        let body_entry = self.point(builder, body_anchor, Vec::new())?;
        self.session
            .record_loop_site(builder, node, condition_entry, body_entry)?;
        let updates = update
            .map(|update| {
                self.point(builder, update, Vec::new())
                    .map(|update_entry| vec![(update, update_entry)])
            })
            .transpose()?
            .unwrap_or_default();
        let initializers =
            initializer.map_or_else(Vec::new, |initializer| vec![(initializer, entry)]);
        let label = self.next_control_label();
        let loop_scope = schedule_loop_flow(
            builder,
            &self.session,
            entry,
            next,
            scope,
            Some(label.clone()),
            &initializers,
            condition.map(|condition| (condition, condition_entry)),
            condition_entry,
            EdgeTarget::normal(condition_entry),
            (body_anchor, body_entry),
            &updates,
            stack,
            |node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit: None,
            },
            |node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit: None,
            },
            |node, entry, next, scope| {
                if bodies.len() == 1 {
                    Work::Statement {
                        node,
                        entry,
                        next,
                        scope,
                    }
                } else {
                    Work::StatementList {
                        node,
                        entry,
                        next,
                        scope,
                    }
                }
            },
            |node, entry, when_true, when_false, scope| Work::Condition {
                node,
                entry,
                when_true,
                when_false,
                scope,
            },
        )?;
        self.extend_controls(
            scope,
            loop_scope,
            PhpControlFrame {
                label,
                kind: PhpControlKind::Loop,
            },
        );
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn foreach_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let body = node.child_by_field_name("body");
        let mut operands = named_children(node)
            .into_iter()
            .filter(|child| body.is_none_or(|body| child.id() != body.id()))
            .filter(|child| child.kind() != "by_ref")
            .collect::<Vec<_>>();
        let iterable = operands
            .first()
            .copied()
            .ok_or_else(|| missing_field(node, "iterable"))?;
        operands.remove(0);
        let test = self.point(builder, node, Vec::new())?;
        let binding = self.point(builder, node, Vec::new())?;
        self.emit_foreach_binding(builder, node, binding, iterable)?;
        let body_entry = self.point(builder, body.unwrap_or(node), Vec::new())?;
        let loop_scope =
            self.push_loop_scope(builder, scope, next, test, ControlEdgeKind::LoopBack)?;
        // A native PHP array is traversed by the language itself: acquiring
        // and advancing the foreach cursor invokes no user-defined iterator
        // methods. The simple targets accepted by `php_foreach_targets` also
        // need no destructuring or by-reference assignment protocol. Their
        // value flow was emitted above, so this exact structured shape has no
        // omitted call or exceptional transfer. Objects, references, and
        // destructuring retain the gaps because their runtime protocols can
        // execute user code or fail.
        let (_, unlowered_target) = php_foreach_targets(node);
        let locally_bound_array = iterable.kind() == "variable_name" && {
            let name = php_variable_name(self.prepared.source(), iterable);
            self.locals
                .get(name)
                .is_some_and(|binding| binding.declaration_start < iterable.start_byte())
                && self.local_type_of(iterable) == Some(PhpLocalType::Array)
        };
        let native_array_iteration = !unlowered_target
            && (iterable.kind() == "array_creation_expression" || locally_bound_array);
        if !native_array_iteration {
            // Over an object, the values bound above are not the iterable's
            // index cells: `Iterator::current()`/`key()`, the iterator that
            // `IteratorAggregate::getIterator()` returns, or the object's
            // visible properties produce them, and the iterator methods are
            // user code that can read and write any heap. A Point Calls gap
            // has no default impacts, so state them here; without them no
            // value-flow consumer sees the gap, and a sink fed by the loop
            // variable reads as a proven clean negative (#13434).
            self.session.add_gap_with_impacts_and_discharge(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
                    .with(SemanticGapImpact::Aliasing)
                    .with(SemanticGapImpact::HeapRead)
                    .with(SemanticGapImpact::HeapWrite),
                SemanticGapKind::Unknown,
                SemanticGapDischarge::None,
                "foreach iterator acquisition and advancement calls require runtime refinement",
            )?;
            self.session.record_gap(
                builder,
                test,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "foreach iterator and destructuring failures are not lowered",
            )?;
        }
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_true(binding))?;
        self.session
            .add_target_edge(builder, test, EdgeTarget::conditional_false(next.point))?;
        let body_next = EdgeTarget::loop_back(test);
        if let Some(body) = body {
            stack.push(Work::Statement {
                node: body,
                entry: body_entry,
                next: body_next,
                scope: loop_scope,
            });
        } else {
            self.session
                .add_target_edge(builder, body_entry, body_next)?;
        }
        self.schedule_expressions(
            builder,
            binding,
            &operands,
            EdgeTarget::normal(body_entry),
            loop_scope,
            stack,
        )?;
        stack.push(Work::Expression {
            node: iterable,
            entry,
            next: EdgeTarget::normal(test),
            scope: loop_scope,
            chain_short_circuit: None,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn switch_statement(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        // The outer parentheses are part of switch syntax, not a value expression.
        let value = first_runtime_named_child(condition)
            .ok_or_else(|| missing_field(condition, "value"))?;
        let body = required_field(node, "body")?;
        let dispatch = self.point(builder, node, Vec::new())?;
        let switch_scope = self.push_switch_scope(builder, scope, next)?;
        let cases = named_children(body)
            .into_iter()
            .filter(|child| matches!(child.kind(), "case_statement" | "default_statement"))
            .collect::<Vec<_>>();
        if cases.is_empty() {
            self.session.add_target_edge(builder, dispatch, next)?;
        } else {
            let entries = cases
                .iter()
                .map(|case| self.point(builder, *case, Vec::new()))
                .collect::<Result<Vec<_>, _>>()?;
            for (index, case) in cases.iter().enumerate().rev() {
                let statements = named_children(*case)
                    .into_iter()
                    .filter(|child| is_statement_or_error(*child))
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

            let mut no_match = cases
                .iter()
                .position(|case| case.kind() == "default_statement")
                .map(|index| EdgeTarget::normal(entries[index]))
                .unwrap_or(next);
            for (index, case) in cases.iter().enumerate().rev() {
                if case.kind() != "case_statement" {
                    continue;
                }
                let predicate = required_field(*case, "value")?;
                let predicate_entry = self.point(builder, predicate, Vec::new())?;
                let comparison = self.point(builder, *case, Vec::new())?;
                self.add_magic_dispatch_gaps(
                    builder,
                    comparison,
                    "switch loose comparison and conversion",
                )?;
                self.session.add_target_edge(
                    builder,
                    comparison,
                    EdgeTarget {
                        point: entries[index],
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
                self.session.add_target_edge(
                    builder,
                    comparison,
                    EdgeTarget::conditional_false(no_match.point),
                )?;
                stack.push(Work::Expression {
                    node: predicate,
                    entry: predicate_entry,
                    next: EdgeTarget::normal(comparison),
                    scope: switch_scope,
                    chain_short_circuit: None,
                });
                no_match = EdgeTarget::normal(predicate_entry);
            }
            self.session.add_target_edge(builder, dispatch, no_match)?;
        }
        stack.push(Work::Expression {
            node: value,
            entry,
            next: EdgeTarget::normal(dispatch),
            scope: switch_scope,
            chain_short_circuit: None,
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
    ) -> Result<(), PhpLoweringError> {
        let body = required_field(node, "body")?;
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
            .map(|clause| required_field(clause, "body"))
            .transpose()?;

        let (cleanup_scope, cleanup_region) = if let Some(finalizer) = finalizer {
            let region = CleanupRegionId::new(
                u32::try_from(self.cleanups.len())
                    .map_err(|_| PhpLoweringError::Invalid("too many cleanup regions".into()))?,
            );
            self.cleanups.push(CleanupRegion {
                id: region,
                body: finalizer,
                outer_scope: scope,
            });
            let cleanup_scope =
                builder.push_scope(Some(scope), ScopeBinding::Cleanup { region })?;
            self.copy_controls(scope, cleanup_scope);
            (cleanup_scope, Some(region))
        } else {
            (scope, None)
        };

        let normal_destination = if cleanup_region.is_some() && next.kind != ControlEdgeKind::Normal
        {
            let relay = self.point(builder, node, Vec::new())?;
            self.session.add_target_edge(builder, relay, next)?;
            relay
        } else {
            next.point
        };
        let normal_route = cleanup_region
            .map(|region| builder.normal_cleanup_completion(region, normal_destination))
            .transpose()?;

        let catch_bodies = catches
            .iter()
            .map(|clause| required_field(*clause, "body"))
            .collect::<Result<Vec<_>, _>>()?;
        let catch_entries = catches
            .iter()
            .map(|clause| self.point(builder, *clause, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        let try_scope = if catch_entries.is_empty() {
            cleanup_scope
        } else {
            let dispatcher = self.point(builder, node, Vec::new())?;
            self.session.record_gap(
                builder,
                dispatcher,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "catch type matching, union selection, and throwable binding require runtime refinement",
            )?;
            for catch_entry in &catch_entries {
                self.session.add_target_edge(
                    builder,
                    dispatcher,
                    EdgeTarget {
                        point: *catch_entry,
                        kind: ControlEdgeKind::SwitchCase,
                    },
                )?;
            }
            let unmatched = self.point(builder, node, Vec::new())?;
            self.session.add_target_edge(
                builder,
                dispatcher,
                EdgeTarget::exceptional(unmatched),
            )?;
            self.abrupt(
                builder,
                unmatched,
                cleanup_scope,
                CompletionKind::Throw,
                None,
                stack,
            )?;
            let handler_scope = builder.push_scope(
                Some(cleanup_scope),
                ScopeBinding::Handler { entry: dispatcher },
            )?;
            self.copy_controls(cleanup_scope, handler_scope);
            handler_scope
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

    #[allow(clippy::too_many_arguments)]
    fn operator_assignment_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let boundary = self.point(builder, node, Vec::new())?;
        let children = runtime_expression_children(node);
        if !self.is_closed_concatenation_assignment(node) {
            self.note_unspecified_evaluation_order(builder, boundary, node, &children)?;
            self.add_magic_dispatch_gaps(builder, boundary, "operator or assignment dispatch")?;
        }
        if matches!(
            node.kind(),
            "augmented_assignment_expression" | "update_expression"
        ) {
            // The new value is computed from the old target and the right
            // operand, which both evaluate as children before the write, so
            // the flows precede the assignment that publishes the result.
            let result = self.expression_value(
                builder,
                node,
                expression_value_kind(self.prepared.source(), node),
            )?;
            let operands = children
                .iter()
                .map(|child| {
                    self.expression_value(
                        builder,
                        *child,
                        expression_value_kind(self.prepared.source(), *child),
                    )
                })
                .collect::<Result<Vec<_>, _>>()?;
            self.session
                .append_language_defined_value_flows(builder, boundary, operands, result)?;
        }
        if let Some(target) = self.operator_write_target(node) {
            let value = self.expression_value(
                builder,
                node,
                expression_value_kind(self.prepared.source(), node),
            )?;
            self.append_effect(
                builder,
                boundary,
                SemanticEffect::Assignment { target, value },
            )?;
        }
        self.session.add_target_edge(builder, boundary, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &children,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    /// `$local .= operand` over operands that convert without user code is
    /// the closed concatenation it abbreviates, written back to a local.
    fn is_closed_concatenation_assignment(&self, node: Node<'tree>) -> bool {
        if node.kind() != "augmented_assignment_expression"
            || !node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == ".=")
            || self.operator_write_target(node).is_none()
        {
            return false;
        }
        let operands = runtime_expression_children(node);
        operands
            .iter()
            .all(|operand| self.converts_to_string_without_user_code(*operand))
            && self.operands_have_closed_evaluation_order(&operands)
    }

    fn operator_write_target(&self, node: Node<'tree>) -> Option<ValueId> {
        let target = node
            .child_by_field_name("left")
            .or_else(|| node.child_by_field_name("argument"))
            .or_else(|| node.child_by_field_name("operand"))?;
        if target.kind() != "variable_name" {
            return None;
        }
        let name = php_variable_name(self.prepared.source(), target);
        let (value, flow) = self.binding_value(name)?;
        matches!(flow, ValueFlowKind::Local | ValueFlowKind::Parameter).then_some(value)
    }

    #[allow(clippy::too_many_arguments)]
    fn expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_short_circuit: Option<ProgramPointId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        match node.kind() {
            "function_call_expression"
            | "member_call_expression"
            | "nullsafe_member_call_expression"
            | "scoped_call_expression"
            | "object_creation_expression" => {
                if is_first_class_callable(node) {
                    self.first_class_callable(
                        builder,
                        node,
                        entry,
                        next,
                        scope,
                        chain_short_circuit,
                        stack,
                    )
                } else {
                    self.call_expression(
                        builder,
                        node,
                        entry,
                        next,
                        scope,
                        chain_short_circuit,
                        stack,
                    )
                }
            }
            "anonymous_function" | "arrow_function" => {
                self.callable_expression(builder, node, entry, next)
            }
            "throw_expression" => self.throw_expression(builder, node, entry, scope, stack),
            "yield_expression" => self.yield_expression(builder, node, entry, scope, stack),
            "match_expression" => self.match_expression(builder, node, entry, next, scope, stack),
            "conditional_expression" => {
                self.conditional_expression(builder, node, entry, next, scope, stack)
            }
            "binary_expression" if php_short_circuit_operator(node).is_some() => {
                self.short_circuit_expression(builder, node, entry, next, scope, stack)
            }
            "include_expression"
            | "include_once_expression"
            | "require_expression"
            | "require_once_expression" => {
                self.include_boundary(builder, node, entry, next, scope, stack)
            }
            "exit_statement" => self.exit_boundary(builder, node, entry, scope, stack),
            "member_access_expression"
            | "nullsafe_member_access_expression"
            | "scoped_property_access_expression"
            | "subscript_expression"
            | "class_constant_access_expression" => self.chain_access_expression(
                builder,
                node,
                entry,
                next,
                scope,
                chain_short_circuit,
                stack,
            ),
            "clone_expression" => {
                let boundary = self.point(builder, node, Vec::new())?;
                self.add_magic_dispatch_gaps(
                    builder,
                    boundary,
                    "clone and magic __clone dispatch",
                )?;
                self.session.record_gap(
                    builder,
                    boundary,
                    SemanticGapSubject::Point,
                    SemanticCapability::ResourceManagement,
                    SemanticGapKind::Unknown,
                    "cloned object lifetime and destructor/resource effects are not lowered",
                )?;
                self.session.add_target_edge(builder, boundary, next)?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(boundary),
                    scope,
                    stack,
                )
            }
            "assignment_expression" => {
                self.assignment_expression(builder, node, entry, next, scope, stack)
            }
            "augmented_assignment_expression" | "update_expression" => {
                self.operator_assignment_expression(builder, node, entry, next, scope, stack)
            }
            "reference_assignment_expression"
            | "binary_expression"
            | "unary_op_expression"
            | "cast_expression" => {
                let boundary = self.point(builder, node, Vec::new())?;
                let children = runtime_expression_children(node);
                if self.is_closed_strict_scalar_binding_comparison(node)
                    && children
                        .iter()
                        .any(|child| !self.is_effect_free_operand(*child))
                {
                    self.note_unspecified_evaluation_order(builder, boundary, node, &children)?;
                }
                if !self.is_scalar_operator_syntax(node)
                    && !self.is_closed_strict_literal_comparison(node)
                    && !self.is_closed_strict_scalar_binding_comparison(node)
                    && !php_is_negated_numeric_literal(node)
                    && !self.is_closed_concatenation(node)
                {
                    self.note_unspecified_evaluation_order(builder, boundary, node, &children)?;
                    self.add_magic_dispatch_gaps(
                        builder,
                        boundary,
                        "operator or assignment dispatch",
                    )?;
                }
                if node.kind() != "reference_assignment_expression"
                    && !php_operator_result_is_data_free(self.prepared.source(), node)
                {
                    // Value-carrying operators retain their operands' data.
                    let result = self.expression_value(
                        builder,
                        node,
                        expression_value_kind(self.prepared.source(), node),
                    )?;
                    let operands = children
                        .iter()
                        .map(|child| {
                            self.expression_value(
                                builder,
                                *child,
                                expression_value_kind(self.prepared.source(), *child),
                            )
                        })
                        .collect::<Result<Vec<_>, _>>()?;
                    self.session
                        .append_language_defined_value_flows(builder, boundary, operands, result)?;
                }
                self.session.add_target_edge(builder, boundary, next)?;
                self.schedule_expressions(
                    builder,
                    entry,
                    &children,
                    EdgeTarget::normal(boundary),
                    scope,
                    stack,
                )
            }
            "array_creation_expression" if !is_php_assignment_target(node) => {
                self.array_creation_expression(builder, node, entry, next, scope, stack)
            }
            "array_creation_expression"
            | "list_literal"
            | "pair"
            | "array_element_initializer"
            | "sequence_expression"
            | "argument"
            | "arguments"
            | "variadic_unpacking"
            | "string_value"
            | "print_intrinsic" => {
                let children = runtime_expression_children(node);
                self.note_unspecified_evaluation_order(builder, entry, node, &children)?;
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "dynamic_variable_name" => {
                // `$$name` reads whichever local the name's value spells at
                // run time, and no stable local stands behind it.
                self.session.record_gap(
                    builder,
                    entry,
                    SemanticGapSubject::Point,
                    SemanticCapability::Values,
                    SemanticGapKind::Unknown,
                    "PHP variable-variable reads a local named at run time",
                )?;
                let children = runtime_expression_children(node);
                self.schedule_expressions(builder, entry, &children, next, scope, stack)
            }
            "shell_command_expression" => {
                self.shell_command(builder, node, entry, next, scope, stack)
            }
            "encapsed_string" | "heredoc" | "nowdoc" => {
                self.string_literal(builder, node, entry, next, scope, stack)
            }
            "parenthesized_expression" | "error_suppression_expression" => {
                let value =
                    first_runtime_named_child(node).ok_or_else(|| missing_field(node, "value"))?;
                let boundary = self.point(builder, node, Vec::new())?;
                let source = self.expression_value(
                    builder,
                    value,
                    expression_value_kind(self.prepared.source(), value),
                )?;
                let result = self.expression_value(
                    builder,
                    node,
                    expression_value_kind(self.prepared.source(), node),
                )?;
                self.session.append_language_defined_value_flows(
                    builder,
                    boundary,
                    [source],
                    result,
                )?;
                self.session.add_target_edge(builder, boundary, next)?;
                self.schedule_expressions_with_first_chain_short_circuit(
                    builder,
                    entry,
                    &[value],
                    EdgeTarget::normal(boundary),
                    scope,
                    chain_short_circuit,
                    stack,
                )
            }
            kind if is_runtime_leaf(kind) => self.leaf_expression(builder, node, entry, next),
            _ => self.unhandled_control_syntax(builder, node, entry),
        }
    }

    /// Close null comparisons over bindings or literals, and otherwise close
    /// loose comparisons only with non-object operands and at least one proven
    /// non-array operand. Two possible arrays can recurse or abort. Strict
    /// comparisons are handled below.
    ///
    /// PHP 8.3 `Zend/zend_operators.c:2310-2314` returns 1 for
    /// `TYPE_PAIR(IS_OBJECT, IS_NULL)` and -1 for
    /// `TYPE_PAIR(IS_NULL, IS_OBJECT)` before object comparison handlers.
    fn is_scalar_operator_syntax(&self, node: Node<'tree>) -> bool {
        let source = self.prepared.source();
        match node.kind() {
            "binary_expression" => {
                if !node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| {
                        matches!(
                            operator.kind(),
                            "<" | "<=" | ">" | ">=" | "==" | "!=" | "<>"
                        )
                    })
                {
                    return false;
                }
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    return false;
                };
                // Arrays compared to null do not recurse into their elements.
                let null_literal = |operand| {
                    matches!(
                        php_scalar_literal_value_kind(
                            source,
                            peel_php_condition_parentheses(operand)
                        ),
                        Some(SemanticValueKind::Null)
                    )
                };
                let binding_or_literal = |operand| {
                    self.php_condition_binding(peel_php_condition_parentheses(operand))
                        .is_some()
                        || php_is_pure_scalar_literal(source, operand)
                };
                if (null_literal(left) && binding_or_literal(right))
                    || (null_literal(right) && binding_or_literal(left))
                {
                    return true;
                }
                let literal = |operand| {
                    php_scalar_literal_value_kind(source, peel_php_condition_parentheses(operand))
                        .is_some_and(|kind| {
                            matches!(
                                kind,
                                SemanticValueKind::SignedInteger(_)
                                    | SemanticValueKind::UnsignedInteger(_)
                                    | SemanticValueKind::Boolean(_)
                                    | SemanticValueKind::Null
                            )
                        })
                };
                let scalar = |operand| {
                    self.php_condition_binding(peel_php_condition_parentheses(operand))
                        .is_some()
                        && self.local_type_of(operand) == Some(PhpLocalType::Scalar)
                };
                let non_object = |operand| {
                    literal(operand)
                        || (self
                            .php_condition_binding(peel_php_condition_parentheses(operand))
                            .is_some()
                            && matches!(
                                self.local_type_of(operand),
                                Some(
                                    PhpLocalType::Scalar
                                        | PhpLocalType::Plain
                                        | PhpLocalType::Array
                                )
                            ))
                };
                non_object(left)
                    && non_object(right)
                    && (literal(left) || literal(right) || scalar(left) || scalar(right))
            }
            // zend_is_true does not invoke user code, even for objects.
            "unary_op_expression" => php_logical_not_operand(node).is_some_and(|argument| {
                let argument = peel_php_condition_parentheses(argument);
                self.php_condition_binding(argument).is_some()
                    || php_scalar_literal_value_kind(source, argument).is_some()
            }),
            _ => false,
        }
    }

    /// Strict identity comparisons never dispatch user code. Zend returns on a
    /// type mismatch, so a scalar literal excludes the two-array recursive
    /// comparison that can error. It also leaves no competing mutable read:
    /// Zend reads a variable operand after the call.
    fn is_closed_strict_literal_comparison(&self, node: Node<'tree>) -> bool {
        if node.kind() != "binary_expression"
            || !node
                .child_by_field_name("operator")
                .is_some_and(|operator| matches!(operator.kind(), "===" | "!=="))
        {
            return false;
        }
        let (Some(left), Some(right)) = (
            node.child_by_field_name("left"),
            node.child_by_field_name("right"),
        ) else {
            return false;
        };
        [left, right]
            .into_iter()
            .any(|operand| php_is_pure_scalar_literal(self.prepared.source(), operand))
    }

    /// A scalar binding also excludes the two-array identity comparison.
    fn is_closed_strict_scalar_binding_comparison(&self, node: Node<'tree>) -> bool {
        node.kind() == "binary_expression"
            && node
                .child_by_field_name("operator")
                .is_some_and(|op| matches!(op.kind(), "===" | "!=="))
            && ["left", "right"]
                .into_iter()
                .filter_map(|field| node.child_by_field_name(field))
                .any(|operand| {
                    self.php_condition_binding(peel_php_condition_parentheses(operand))
                        .is_some()
                        && self.local_type_of(operand) == Some(PhpLocalType::Scalar)
                })
    }

    #[allow(clippy::too_many_arguments)]
    fn shell_command(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        use brokk_bifrost_semantic::analyzer::semantic::lowering::{
            ShellCommandGapDetails, ShellCommandHooks, lower_shell_command_expression,
        };
        struct Hooks<'a, 'tree, 'targets> {
            context: &'a mut LoweringContext<'tree, 'targets>,
            node: Node<'tree>,
            scope: ScopeFrameId,
            stack: &'a mut Vec<Work<'tree>>,
        }
        impl<'tree, 'targets> ShellCommandHooks<'targets> for Hooks<'_, 'tree, 'targets> {
            type Part = Node<'tree>;
            type Error = PhpLoweringError;
            fn session(&mut self) -> &mut ProcedureLoweringSession<'targets> {
                &mut self.context.session
            }
            fn terminal_point(
                &mut self,
                builder: &mut ProcedureCfgBuilder,
            ) -> Result<ProgramPointId, Self::Error> {
                self.context.point(builder, self.node, Vec::new())
            }
            fn result_value(
                &mut self,
                builder: &mut ProcedureCfgBuilder,
            ) -> Result<ValueId, Self::Error> {
                self.context.expression_value(
                    builder,
                    self.node,
                    expression_value_kind(self.context.prepared.source(), self.node),
                )
            }
            fn gap_details(&self) -> ShellCommandGapDetails {
                ShellCommandGapDetails {
                    call_kind: SemanticGapKind::Unsupported,
                    call_detail: "PHP backtick shell command executes an external process without a synthetic shell_exec call site",
                    exception_detail: "a PHP backtick shell command may trigger an error or warning",
                    value_detail: "a PHP backtick shell command's result is the external command output, which is not modeled",
                }
            }
            fn schedule_parts(
                &mut self,
                builder: &mut ProcedureCfgBuilder,
                entry: ProgramPointId,
                parts: &[Self::Part],
                next: EdgeTarget,
            ) -> Result<(), Self::Error> {
                if parts.is_empty() {
                    return self.context.session.add_target_edge(builder, entry, next);
                }
                let mut continuation = next;
                for (index, part) in parts.iter().enumerate().rev() {
                    if !self.context.converts_to_string_without_user_code(*part) {
                        let conversion = self.context.point(builder, *part, Vec::new())?;
                        self.context.session.add_gap_with_impacts_and_discharge(
                            builder, conversion, SemanticGapSubject::Point, SemanticCapability::Calls,
                            SemanticGapImpacts::single(SemanticGapImpact::ValueFlow)
                                .with(SemanticGapImpact::Aliasing)
                                .with(SemanticGapImpact::HeapRead)
                                .with(SemanticGapImpact::HeapWrite),
                            SemanticGapKind::Unknown, SemanticGapDischarge::None,
                            "shell command interpolation conversion may invoke magic methods or runtime protocols",
                        )?;
                        self.context.session.record_gap(
                            builder, conversion, SemanticGapSubject::Point,
                            SemanticCapability::ExceptionalControlFlow, SemanticGapKind::Unknown,
                            "shell command interpolation conversion failures and implicit exceptions are not lowered",
                        )?;
                        self.context
                            .session
                            .add_target_edge(builder, conversion, continuation)?;
                        continuation = EdgeTarget::normal(conversion);
                    }
                    let part_entry = if index == 0 {
                        entry
                    } else {
                        self.context.point(builder, *part, Vec::new())?
                    };
                    self.stack.push(Work::Expression {
                        node: *part,
                        entry: part_entry,
                        next: continuation,
                        scope: self.scope,
                        chain_short_circuit: None,
                    });
                    continuation = EdgeTarget::normal(part_entry);
                }
                Ok(())
            }
        }
        let parts = php_interpolated_parts(node);
        lower_shell_command_expression(
            &mut Hooks {
                context: self,
                node,
                scope,
                stack,
            },
            builder,
            entry,
            next,
            &parts,
        )
    }

    /// Lower a quoted, heredoc or nowdoc string.
    ///
    /// An interpolated string is built from every part it interpolates, the
    /// way `.` is built from its operands: a variable, an element or property
    /// read, or a `{$expr}` expression, evaluated left to right. Converting a
    /// part runs `__toString` unless the part is proven not to be an object.
    /// A `${name}` part is a variable-variable read, whose own lowering
    /// records the gap.
    #[allow(clippy::too_many_arguments)]
    fn string_literal(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let parts = php_interpolated_parts(node);
        if parts.is_empty() {
            return self.leaf_expression(builder, node, entry, next);
        }
        let terminal = self.point(builder, node, Vec::new())?;
        if !parts
            .iter()
            .all(|part| self.converts_to_string_without_user_code(*part))
        {
            self.add_magic_dispatch_gaps(builder, terminal, "string interpolation conversion")?;
        }
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        self.derive_from_operands(builder, result, &parts, entry, terminal, next, scope, stack)
    }

    /// A `.` whose operands are proven not to be objects converts them to
    /// strings without `__toString`, and two operands that run no code of
    /// their own leave nothing for the unspecified evaluation order to
    /// reorder.
    fn is_closed_concatenation(&self, node: Node<'tree>) -> bool {
        if node.kind() != "binary_expression"
            || !node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == ".")
        {
            return false;
        }
        let operands = runtime_expression_children(node);
        operands
            .iter()
            .all(|operand| self.converts_to_string_without_user_code(*operand))
            && self.operands_have_closed_evaluation_order(&operands)
    }

    fn operands_have_closed_evaluation_order(&self, operands: &[Node<'tree>]) -> bool {
        operands
            .iter()
            .filter(|operand| !self.is_effect_free_operand(**operand))
            .count()
            < 2
    }

    fn converts_to_string_without_user_code(&self, node: Node<'tree>) -> bool {
        self.local_type_of(node)
            .is_some_and(|local| local.converts_to_string_without_user_code())
    }

    /// An operand whose evaluation runs no code and writes nothing: a
    /// literal, a plain variable read, or an element read of a proven array
    /// by such a key. An undefined name or key only warns.
    fn is_effect_free_operand(&self, node: Node<'tree>) -> bool {
        let node = peel_php_condition_parentheses(node);
        match node.kind() {
            "variable_name" => {
                !php_variable_name(self.prepared.source(), node).eq_ignore_ascii_case("GLOBALS")
            }
            "string" | "integer" | "float" | "boolean" | "null" | "nowdoc" => true,
            "unary_op_expression" => php_is_negated_numeric_literal(node),
            "encapsed_string" => runtime_expression_children(node)
                .iter()
                .all(|part| matches!(part.kind(), "string_content" | "escape_sequence")),
            "subscript_expression" => {
                let Some(
                    place @ PhpPlace::Element {
                        object,
                        key: Some(key),
                    },
                ) = php_place(node)
                else {
                    return false;
                };
                object.kind() == "variable_name"
                    && self.access_is_closed(&place)
                    && matches!(
                        peel_php_condition_parentheses(key).kind(),
                        "variable_name" | "string" | "integer"
                    )
            }
            _ => false,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn short_circuit_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let merge = self.point(builder, node, Vec::new())?;
        if php_short_circuit_operator(node) == Some("??") {
            // `$a ?? $b` is the left operand when it is set and the right one
            // otherwise; the merge reads both alternatives. The operands are
            // lowered as conditions, which peel parentheses without giving
            // the wrapper a value, so the merge reads the peeled operand.
            let result = self.expression_value(
                builder,
                node,
                expression_value_kind(self.prepared.source(), node),
            )?;
            let operands = [
                required_field(node, "left")?,
                required_field(node, "right")?,
            ]
            .into_iter()
            .map(|operand| {
                let operand = peel_php_condition_parentheses(operand);
                self.expression_value(
                    builder,
                    operand,
                    expression_value_kind(self.prepared.source(), operand),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
            self.session
                .append_language_defined_value_flows(builder, merge, operands, result)?;
        }
        self.session.add_target_edge(builder, merge, next)?;
        stack.push(Work::Condition {
            node,
            entry,
            when_true: EdgeTarget::conditional_true(merge),
            when_false: EdgeTarget::conditional_false(merge),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn chain_access_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_short_circuit: Option<ProgramPointId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let boundary = self.point(builder, node, Vec::new())?;
        // A write target is not a read: a declined store still schedules its
        // own operands, and the target itself must mint no load of the
        // location that statement overwrites.
        match php_place(node).filter(|_| !is_php_assignment_target(node)) {
            Some(place) => self.emit_memory_load(builder, boundary, &place, node)?,
            None => {
                let detail = match node.kind() {
                    "subscript_expression" => "array access and ArrayAccess protocol dispatch",
                    "class_constant_access_expression" => {
                        "class constant resolution, autoload, and access checks"
                    }
                    "scoped_property_access_expression" => {
                        "static property resolution, autoload, and access checks"
                    }
                    _ => "computed property access and magic property dispatch",
                };
                self.add_magic_dispatch_gaps(builder, boundary, detail)?;
            }
        }
        self.session.add_target_edge(builder, boundary, next)?;

        let chain_destination = chain_short_circuit.unwrap_or(next.point);
        if node.kind() == "nullsafe_member_access_expression" {
            let object = required_field(node, "object")?;
            let object_entry = self.point(builder, object, Vec::new())?;
            let decision = self.point(builder, node, Vec::new())?;
            let remaining = runtime_expression_children(node)
                .into_iter()
                .filter(|child| child.id() != object.id())
                .collect::<Vec<_>>();
            self.session.add_target_edge(
                builder,
                decision,
                EdgeTarget::conditional_false(chain_destination),
            )?;
            self.schedule_nullable_tail(builder, decision, &remaining, boundary, scope, stack)?;
            self.session
                .add_target_edge(builder, entry, EdgeTarget::normal(object_entry))?;
            stack.push(Work::Expression {
                node: object,
                entry: object_entry,
                next: EdgeTarget::normal(decision),
                scope,
                chain_short_circuit: Some(chain_destination),
            });
            return Ok(());
        }

        let children = runtime_expression_children(node);
        self.schedule_expressions_with_first_chain_short_circuit(
            builder,
            entry,
            &children,
            EdgeTarget::normal(boundary),
            scope,
            Some(chain_destination),
            stack,
        )
    }

    fn schedule_nullable_tail(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        decision: ProgramPointId,
        remaining: &[Node<'tree>],
        boundary: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        if remaining.is_empty() {
            return self.session.add_target_edge(
                builder,
                decision,
                EdgeTarget::conditional_true(boundary),
            );
        }
        let first = self.point(builder, remaining[0], Vec::new())?;
        self.session
            .add_target_edge(builder, decision, EdgeTarget::conditional_true(first))?;
        self.schedule_expressions_from_first(
            builder,
            first,
            remaining,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn conditional_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        let body = node.child_by_field_name("body");
        let alternative = required_field(node, "alternative")?;
        let merge = self.point(builder, node, Vec::new())?;
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let operands = [body.unwrap_or(condition), alternative]
            .into_iter()
            .map(|operand| {
                // Condition-position parentheses have no value exit: adding
                // points changes guard and branch relations for if and while.
                let operand = peel_php_condition_parentheses(operand);
                self.expression_value(
                    builder,
                    operand,
                    expression_value_kind(self.prepared.source(), operand),
                )
            })
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .append_language_defined_value_flows(builder, merge, operands, result)?;
        let alternative_entry = self.point(builder, alternative, Vec::new())?;
        self.session.add_target_edge(builder, merge, next)?;
        stack.push(Work::Expression {
            node: alternative,
            entry: alternative_entry,
            next: EdgeTarget::normal(merge),
            scope,
            chain_short_circuit: None,
        });
        let true_target = if let Some(body) = body {
            let body_entry = self.point(builder, body, Vec::new())?;
            stack.push(Work::Expression {
                node: body,
                entry: body_entry,
                next: EdgeTarget::normal(merge),
                scope,
                chain_short_circuit: None,
            });
            body_entry
        } else {
            merge
        };
        stack.push(Work::Condition {
            node: condition,
            entry,
            when_true: EdgeTarget::conditional_true(true_target),
            when_false: EdgeTarget::conditional_false(alternative_entry),
            scope,
        });
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn match_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let condition = required_field(node, "condition")?;
        // The outer parentheses are part of match syntax, not a value expression.
        let subject = first_runtime_named_child(condition)
            .ok_or_else(|| missing_field(condition, "value"))?;
        let body = required_field(node, "body")?;
        let arms = named_children_without_comments(body);
        let merge = self.point(builder, node, Vec::new())?;
        self.session.add_target_edge(builder, merge, next)?;

        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let mut values = Vec::new();
        let mut conditional_candidates = Vec::new();
        let mut default_entry = None;
        for arm in arms {
            let arm_value = required_field(arm, "return_expression")?;
            values.push(self.expression_value(
                builder,
                arm_value,
                expression_value_kind(self.prepared.source(), arm_value),
            )?);
            let result = arm_value;
            let result_entry = self.point(builder, result, Vec::new())?;
            stack.push(Work::Expression {
                node: result,
                entry: result_entry,
                next: EdgeTarget::normal(merge),
                scope,
                chain_short_circuit: None,
            });
            match arm.kind() {
                "match_conditional_expression" => {
                    let conditions = required_field(arm, "conditional_expressions")?;
                    for predicate in named_children_without_comments(conditions) {
                        conditional_candidates.push((predicate, result_entry));
                    }
                }
                "match_default_expression" => default_entry = Some(result_entry),
                _ => {}
            }
        }

        self.session
            .append_language_defined_value_flows(builder, merge, values, result)?;

        let unmatched = if let Some(default_entry) = default_entry {
            EdgeTarget::normal(default_entry)
        } else {
            let unmatched = self.point(builder, node, Vec::new())?;
            let exception = self.value(builder, unmatched, SemanticValueKind::Exception)?;
            self.append_effect(
                builder,
                unmatched,
                SemanticEffect::Throw {
                    value: Some(exception),
                },
            )?;
            self.session.record_gap(
                builder,
                unmatched,
                SemanticGapSubject::Point,
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unknown,
                "non-exhaustive match throws UnhandledMatchError; allocation and runtime details are not refined",
            )?;
            self.abrupt(
                builder,
                unmatched,
                scope,
                CompletionKind::Throw,
                None,
                stack,
            )?;
            EdgeTarget::exceptional(unmatched)
        };

        let mut no_match = unmatched;
        for (predicate, result_entry) in conditional_candidates.into_iter().rev() {
            let predicate_entry = self.point(builder, predicate, Vec::new())?;
            let comparison = self.point(builder, predicate, Vec::new())?;
            self.session.add_target_edge(
                builder,
                comparison,
                EdgeTarget {
                    point: result_entry,
                    kind: ControlEdgeKind::SwitchCase,
                },
            )?;
            self.session.add_target_edge(
                builder,
                comparison,
                EdgeTarget::conditional_false(no_match.point),
            )?;
            stack.push(Work::Expression {
                node: predicate,
                entry: predicate_entry,
                next: EdgeTarget::normal(comparison),
                scope,
                chain_short_circuit: None,
            });
            no_match = EdgeTarget::normal(predicate_entry);
        }
        stack.push(Work::Expression {
            node: subject,
            entry,
            next: no_match,
            scope,
            chain_short_circuit: None,
        });
        Ok(())
    }

    fn yield_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let values = runtime_expression_children(node);
        let boundary = if values.is_empty() {
            entry
        } else {
            self.point(builder, node, Vec::new())?
        };
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Point,
            SemanticCapability::GeneratorSuspension,
            SemanticGapKind::Unsupported,
            "yield suspension, sent values, thrown exceptions, and resumption are not lowered",
        )?;
        if has_direct_token(node, "from") {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "yield-from iterator and delegation operations are not represented as call sites",
            )?;
        }
        if values.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &values,
                EdgeTarget::normal(boundary),
                scope,
                stack,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn include_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let boundary = self.point(builder, node, Vec::new())?;
        for (capability, kind, detail) in [
            (
                SemanticCapability::Calls,
                SemanticGapKind::Unsupported,
                "include/require file execution is not represented as a fabricated call site",
            ),
            (
                SemanticCapability::ExceptionalControlFlow,
                SemanticGapKind::Unsupported,
                "include warnings, require failures, and included-code exceptions are not lowered",
            ),
            (
                SemanticCapability::NormalControlFlow,
                SemanticGapKind::Unknown,
                "included code may define declarations, return a value, or terminate execution",
            ),
        ] {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                capability,
                kind,
                detail,
            )?;
        }
        self.session.add_target_edge(builder, boundary, next)?;
        let values = runtime_expression_children(node);
        self.schedule_expressions(
            builder,
            entry,
            &values,
            EdgeTarget::normal(boundary),
            scope,
            stack,
        )
    }

    fn exit_boundary(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let values = runtime_expression_children(node);
        let boundary = if values.is_empty() {
            entry
        } else {
            self.point(builder, node, Vec::new())?
        };
        for (capability, detail) in [
            (
                SemanticCapability::NonLocalControl,
                "exit/die process termination has no procedure-local continuation",
            ),
            (
                SemanticCapability::CleanupControlFlow,
                "shutdown functions, output flushing, and finalization during exit are not lowered",
            ),
            (
                SemanticCapability::ResourceManagement,
                "process-exit resource and destructor cleanup is not lowered",
            ),
        ] {
            self.session.record_gap(
                builder,
                boundary,
                SemanticGapSubject::Point,
                capability,
                SemanticGapKind::Unsupported,
                detail,
            )?;
        }
        if values.is_empty() {
            Ok(())
        } else {
            self.schedule_expressions(
                builder,
                entry,
                &values,
                EdgeTarget::normal(boundary),
                scope,
                stack,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn call_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_short_circuit: Option<ProgramPointId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let invoke = self.point(builder, node, Vec::new())?;
        let normal = self.point(builder, node, Vec::new())?;
        let exceptional = self.point(builder, node, Vec::new())?;
        let callable_anchor = php_callable_anchor(node).unwrap_or(node);
        // Only a syntactically inline callable has an unambiguous target here.
        // Local variables require a separate reaching-definition proof.
        let mut inline = callable_anchor;
        while inline.kind() == "parenthesized_expression" {
            let Some(inner) = first_runtime_named_child(inline) else {
                break;
            };
            inline = inner;
        }
        let inline_target = (node.kind() == "function_call_expression"
            && matches!(inline.kind(), "anonymous_function" | "arrow_function")
            && !php_closure_captures_by_reference(inline))
        .then(|| self.procedure_targets.get(&inline.id()).copied())
        .flatten()
        // Calling a generator only creates it; its body runs when iterated.
        .filter(|spec| !spec.properties.is_generator);
        let callee = if inline_target.is_some() {
            self.expression_value(builder, inline, SemanticValueKind::Callable)?
        } else {
            self.session
                .add_node_value(builder, callable_anchor, SemanticValueKind::Callable)?
        };
        let result = self.expression_value(builder, node, SemanticValueKind::Temporary)?;
        let thrown =
            self.session
                .add_node_value(builder, callable_anchor, SemanticValueKind::Exception)?;
        let receiver_node = matches!(
            node.kind(),
            "member_call_expression" | "nullsafe_member_call_expression"
        )
        .then(|| node.child_by_field_name("object"))
        .flatten();
        let receiver = receiver_node
            .map(|receiver| {
                self.expression_value(
                    builder,
                    receiver,
                    expression_value_kind(self.prepared.source(), receiver),
                )
            })
            .transpose()?;
        let callable_kind = match node.kind() {
            "member_call_expression" | "nullsafe_member_call_expression" => {
                CallableReferenceKind::BoundMethod
            }
            "scoped_call_expression" => CallableReferenceKind::StaticMethod,
            "object_creation_expression" => CallableReferenceKind::Constructor,
            _ => CallableReferenceKind::Function,
        };
        let resolution = inline_target
            .map(|target| CallableTargetResolution::Proven(CallableTarget::Local(target.id)))
            .unwrap_or(CallableTargetResolution::Unknown);
        self.callable_reference(
            builder,
            invoke,
            callee,
            callable_kind,
            resolution.clone(),
            receiver,
        )?;

        let mut arguments = Vec::new();
        let mut incomplete_argument_mapping = false;
        for argument in call_arguments(node) {
            let Some(value_node) = php_call_argument_value(argument) else {
                incomplete_argument_mapping = true;
                continue;
            };
            let value = self.expression_value(
                builder,
                value_node,
                expression_value_kind(self.prepared.source(), value_node),
            )?;
            let semantic = match php_call_argument_shape(argument) {
                PhpCallArgumentShape::Positional => {
                    SemanticCallArgument::direct(value, ArgumentDomain::Positional)
                }
                PhpCallArgumentShape::Named => {
                    let name = argument
                        .child_by_field_name("name")
                        .map(|name| {
                            normalize_php_name(
                                node_text(self.prepared.source(), name).unwrap_or_default(),
                            )
                        })
                        .filter(|name| !name.is_empty())
                        .ok_or_else(|| {
                            PhpLoweringError::Invalid(
                                "PHP named argument is missing its structured name".into(),
                            )
                        })?;
                    SemanticCallArgument::keyword(value, name)
                }
                PhpCallArgumentShape::Spread => {
                    incomplete_argument_mapping = true;
                    SemanticCallArgument {
                        value,
                        expansion: CallArgumentExpansion::Spread(
                            ArgumentDomain::PositionalOrKeyword,
                        ),
                        keyword: None,
                    }
                }
                PhpCallArgumentShape::Reference | PhpCallArgumentShape::Placeholder => {
                    incomplete_argument_mapping = true;
                    SemanticCallArgument::unclassified(value)
                }
            };
            arguments.push(semantic);
        }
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
        if callable_kind == CallableReferenceKind::Constructor {
            self.session
                .add_allocation(builder, normal, result, AllocationKind::Object)?;
        }
        if incomplete_argument_mapping {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::ParameterFlow,
                SemanticGapKind::Unsupported,
                "PHP unpacked and by-reference arguments require resolved parameter binding",
            )?;
        }
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::normal(normal))?;
        self.session
            .add_target_edge(builder, invoke, EdgeTarget::exceptional(exceptional))?;
        self.session.add_target_edge(builder, normal, next)?;
        self.abrupt(
            builder,
            exceptional,
            scope,
            CompletionKind::Throw,
            None,
            stack,
        )?;
        self.resolution_gaps(builder, invoke, callee, call_site, &resolution)?;
        if php_symbol_table_function(self.prepared.source(), node) {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unknown,
                "extract and compact inspect or synthesize local bindings through the PHP symbol table",
            )?;
        }
        let uses_runtime_class_dispatch =
            runtime_class_dispatch_scope(self.prepared.source(), node);
        if receiver.is_some() || uses_runtime_class_dispatch {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::CallSite(call_site),
                SemanticCapability::DynamicDispatch,
                SemanticGapKind::Unknown,
                "member, late-static, or runtime-class dispatch may select an override, constructor, or magic method; receiver/runtime class and complete target coverage require class-hierarchy refinement",
            )?;
        }
        // A class this file states in full, with no supertype, no interface,
        // no trait use, and no `__destruct`, runs no user code when its
        // instance is released. There is then no destructor timing to lower
        // and nothing for the gap to refine, so publishing one would hold
        // every allocation's snapshot open on a question the source answers.
        if node.kind() == "object_creation_expression" && !self.creation_lifetime_is_closed(node) {
            self.session.record_gap(
                builder,
                invoke,
                SemanticGapSubject::Point,
                SemanticCapability::ResourceManagement,
                SemanticGapKind::Unknown,
                "object destructor timing and resource lifetime are not lowered",
            )?;
        }

        if node.kind() == "nullsafe_member_call_expression" {
            let object = required_field(node, "object")?;
            let object_entry = self.point(builder, object, Vec::new())?;
            let decision = self.point(builder, node, Vec::new())?;
            let remaining = nullsafe_call_tail(node);
            let chain_destination = chain_short_circuit.unwrap_or(next.point);
            self.session.add_target_edge(
                builder,
                decision,
                EdgeTarget::conditional_false(chain_destination),
            )?;
            if remaining.is_empty() {
                self.session.add_target_edge(
                    builder,
                    decision,
                    EdgeTarget::conditional_true(invoke),
                )?;
            } else {
                let first = self.point(builder, remaining[0], Vec::new())?;
                self.session.add_target_edge(
                    builder,
                    decision,
                    EdgeTarget::conditional_true(first),
                )?;
                self.schedule_expressions_from_first(
                    builder,
                    first,
                    &remaining,
                    EdgeTarget::normal(invoke),
                    scope,
                    stack,
                )?;
            }
            self.session
                .add_target_edge(builder, entry, EdgeTarget::normal(object_entry))?;
            stack.push(Work::Expression {
                node: object,
                entry: object_entry,
                next: EdgeTarget::normal(decision),
                scope,
                chain_short_circuit: Some(chain_destination),
            });
            Ok(())
        } else {
            let evaluations = call_operand_evaluations(node);
            let first_chain_short_circuit = matches!(
                node.kind(),
                "member_call_expression" | "scoped_call_expression"
            )
            .then_some(chain_short_circuit.unwrap_or(next.point));
            self.schedule_expressions_with_first_chain_short_circuit(
                builder,
                entry,
                &evaluations,
                EdgeTarget::normal(invoke),
                scope,
                first_chain_short_circuit,
                stack,
            )
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn first_class_callable(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        chain_short_circuit: Option<ProgramPointId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let boundary = self.point(builder, node, Vec::new())?;
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let receiver = matches!(
            node.kind(),
            "member_call_expression" | "nullsafe_member_call_expression"
        )
        .then(|| {
            self.value(
                builder,
                boundary,
                SemanticValueKind::Receiver {
                    dispatch: true,
                    mode: Default::default(),
                },
            )
        })
        .transpose()?;
        let kind = match node.kind() {
            "member_call_expression" | "nullsafe_member_call_expression" => {
                CallableReferenceKind::BoundMethod
            }
            "scoped_call_expression" => CallableReferenceKind::StaticMethod,
            _ => CallableReferenceKind::Function,
        };
        self.callable_reference(
            builder,
            boundary,
            result,
            kind,
            CallableTargetResolution::Unknown,
            receiver,
        )?;
        self.session.record_gap(
            builder,
            boundary,
            SemanticGapSubject::Value(result),
            SemanticCapability::CallableReferences,
            SemanticGapKind::Unknown,
            "first-class callable target requires location-first dispatch refinement",
        )?;
        self.session.add_target_edge(builder, boundary, next)?;
        if node.kind() == "nullsafe_member_call_expression" {
            let object = required_field(node, "object")?;
            let object_entry = self.point(builder, object, Vec::new())?;
            let decision = self.point(builder, node, Vec::new())?;
            let remaining = nullsafe_callable_reference_tail(node);
            let chain_destination = chain_short_circuit.unwrap_or(next.point);
            self.session.add_target_edge(
                builder,
                decision,
                EdgeTarget::conditional_false(chain_destination),
            )?;
            self.schedule_nullable_tail(builder, decision, &remaining, boundary, scope, stack)?;
            self.session
                .add_target_edge(builder, entry, EdgeTarget::normal(object_entry))?;
            stack.push(Work::Expression {
                node: object,
                entry: object_entry,
                next: EdgeTarget::normal(decision),
                scope,
                chain_short_circuit: Some(chain_destination),
            });
            Ok(())
        } else {
            let evaluations = callable_reference_evaluations(node);
            let first_chain_short_circuit = matches!(
                node.kind(),
                "member_call_expression" | "scoped_call_expression"
            )
            .then_some(chain_short_circuit.unwrap_or(next.point));
            self.schedule_expressions_with_first_chain_short_circuit(
                builder,
                entry,
                &evaluations,
                EdgeTarget::normal(boundary),
                scope,
                first_chain_short_circuit,
                stack,
            )
        }
    }

    fn callable_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
    ) -> Result<(), PhpLoweringError> {
        let target = self.procedure_targets.get(&node.id()).copied();
        let entry = if target.is_some_and(|target| {
            target.captures.iter().any(|(name, _, by_reference)| {
                !by_reference && self.rebound_by_reference.contains(name)
            })
        }) {
            self.implicit_closure_boundary(builder, node, entry)?
        } else {
            entry
        };
        let result = self.expression_value(builder, node, SemanticValueKind::Callable)?;
        let metadata = self.metadata(entry)?;
        // By-reference rebinding remains fail-closed until alias modeling (#19810, #19822).
        let by_reference = php_closure_captures_by_reference(node);
        if by_reference {
            for (capture, is_reference) in anonymous_function_capture_entries(node) {
                if is_reference
                    && let Some((binding, _)) =
                        self.binding_value(php_variable_name(self.prepared.source(), capture))
                {
                    self.session.add_gap_with_impacts_and_discharge(
                        builder,
                        entry,
                        SemanticGapSubject::Value(binding),
                        SemanticCapability::Captures,
                        SemanticGapImpacts::NONE,
                        SemanticGapKind::Unsupported,
                        SemanticGapDischarge::RebindAtCallOrSuspension,
                        "a PHP by-reference closure may rebind this binding when it runs",
                    )?;
                }
            }
        }
        let environment = if target.is_some_and(|target| !target.captures.is_empty()) {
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
                    kind: if node.kind() == "arrow_function" {
                        CallableReferenceKind::Lambda
                    } else {
                        CallableReferenceKind::Function
                    },
                    targets: target
                        .map(|target| {
                            CallableTargetResolution::Proven(CallableTarget::Local(target.id))
                        })
                        .unwrap_or(CallableTargetResolution::Unknown),
                    target_evidence: metadata.evidence,
                    bound_receiver: None,
                    environment,
                },
            },
        )?;
        if let (Some(target), Some(environment)) = (target, environment) {
            for (index, (name, _, is_reference)) in target.captures.iter().enumerate() {
                let (source, _) = self.binding_value(name).ok_or_else(|| {
                    PhpLoweringError::Invalid(format!(
                        "PHP captured binding {name} is absent in parent"
                    ))
                })?;
                let destination = lexical_capture_destination(false, index, "php")?;
                let capture = self.session.add_capture(
                    builder,
                    entry,
                    result,
                    target.id,
                    environment,
                    CaptureSource::Value(source),
                    destination,
                    if *is_reference {
                        CaptureMode::Unknown
                    } else {
                        CaptureMode::Value
                    },
                )?;
                if *is_reference {
                    self.session.record_gap(
                        builder,
                        entry,
                        SemanticGapSubject::Capture(capture),
                        SemanticCapability::Captures,
                        SemanticGapKind::Unknown,
                        "PHP by-reference closure capture requires alias modeling",
                    )?;
                }
            }
        }
        if target.is_none() {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Value(result),
                SemanticCapability::CallableReferences,
                SemanticGapKind::Unknown,
                "closure body target and capture environment require location-first refinement",
            )?;
        }
        if target.is_some_and(|target| target.incomplete_captures) && !by_reference {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Value(result),
                SemanticCapability::Captures,
                SemanticGapKind::Unknown,
                "PHP closure capture environment requires refinement",
            )?;
        }
        if by_reference {
            self.session.record_gap(
                builder,
                entry,
                SemanticGapSubject::Point,
                SemanticCapability::Captures,
                SemanticGapKind::Unsupported,
                "PHP closure by-reference captures can rebind the enclosing local",
            )?;
        }
        self.session.add_target_edge(builder, entry, next)
    }

    fn unhandled_control_syntax(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
    ) -> Result<(), PhpLoweringError> {
        self.session
            .add_unhandled_control_syntax_gap(builder, entry, node.kind())
            .map(|_| ())
    }

    /// What one local name or expression holds at this occurrence.
    fn local_type_of(&self, node: Node<'tree>) -> Option<PhpLocalType> {
        php_expression_local_type(
            self.prepared.source(),
            self.classes,
            &self.local_types,
            self.enclosing_class.as_deref(),
            node,
            0,
        )
    }

    /// Whether releasing what this creation expression allocates runs no user
    /// code, so its lifetime holds nothing left to model.
    fn creation_lifetime_is_closed(&self, node: Node<'tree>) -> bool {
        let Some(PhpLocalType::Class(class)) = php_expression_local_type(
            self.prepared.source(),
            self.classes,
            &self.local_types,
            self.enclosing_class.as_deref(),
            node,
            0,
        ) else {
            return false;
        };
        self.classes
            .get(&class)
            .is_some_and(|facts| facts.lifetime_is_closed)
    }

    /// Whether an access to this place can run no user code.
    ///
    /// PHP reaches for `__get`/`__set` only when the property is not an
    /// accessible declared one, and reaches for the `ArrayAccess` protocol
    /// only when the base is an object. A declared property of a class this
    /// file states in full, and an element of a value this procedure proved to
    /// be a PHP array, are therefore settled by the syntax alone.
    fn access_is_closed(&self, place: &PhpPlace<'tree>) -> bool {
        match place {
            PhpPlace::Field { object, name } => {
                let Some(PhpLocalType::Class(class)) = self.local_type_of(*object) else {
                    return false;
                };
                let Some(property) = nonempty_node_text(self.prepared.source(), *name) else {
                    return false;
                };
                self.classes.get(&class).is_some_and(|facts| {
                    facts.access_is_closed && facts.properties.contains_key(property)
                })
            }
            PhpPlace::Element { object, .. } => {
                object.kind() == "array_creation_expression"
                    || self.local_type_of(*object) == Some(PhpLocalType::Array)
            }
        }
    }

    /// The memory-location identity of `$object->name`, and whether it is the
    /// property's own declaration.
    ///
    /// A property is looked up by name at run time, so every occurrence of one
    /// name on one object names the same location whatever the static type
    /// says. The declaration is still the identity that lets two procedures of
    /// a file agree; when this file does not state it -- an unresolved object
    /// class, an imported class, a name two classes share -- the locator falls
    /// back to one interned per property name per procedure, and the caller
    /// publishes a field-identity gap for it.
    fn memory_member_locator(
        &mut self,
        object: Node<'tree>,
        name: Node<'tree>,
    ) -> Result<(SemanticLocator, bool), PhpLoweringError> {
        let property = nonempty_node_text(self.prepared.source(), name);
        let declaration_anchor = property.and_then(|property| {
            let PhpLocalType::Class(class) = self.local_type_of(object)? else {
                return None;
            };
            self.classes
                .get(&class)?
                .properties
                .get(property)
                .copied()
                .flatten()
        });
        if let Some(property) = property
            && declaration_anchor.is_none()
            && let Some(locator) = self.field_locators.get(property)
        {
            return Ok((locator.clone(), false));
        }
        let resolved = declaration_anchor.is_some();
        let anchor = match declaration_anchor {
            Some(anchor) => anchor,
            None => source_anchor(name, 0).map_err(PhpLoweringError::Invalid)?,
        };
        let procedure = self.session.locator();
        let locator = procedure.memory_location_at(anchor);
        if !resolved && let Some(property) = property {
            self.field_locators.insert(property.into(), locator.clone());
        }
        Ok((locator, resolved))
    }

    /// The key value of `$array[key]`, when the key is a constant.
    ///
    /// A store and a load meet on an exact element only when both name the
    /// same value, so one value is interned per distinct key text. A computed
    /// key has no proven identity here and yields `None`, which the caller
    /// turns into an any-element location plus an index-memory gap.
    fn index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
    ) -> Result<Option<ValueId>, PhpLoweringError> {
        let Some(key) = php_constant_key(self.prepared.source(), node) else {
            return Ok(None);
        };
        if let Some(value) = self.constant_index_values.get(&key) {
            let value = *value;
            self.expression_values.insert(node.id(), value);
            return Ok(Some(value));
        }
        let value = self.expression_value(builder, node, SemanticValueKind::Constant)?;
        self.constant_index_values.insert(key, value);
        Ok(Some(value))
    }

    /// The interned key value of an element whose key the source leaves
    /// implicit. It is the value `$array[N]` uses, so a later constant read
    /// meets the literal's store.
    fn implicit_index_value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        key: i64,
        element: Node<'tree>,
    ) -> Result<ValueId, PhpLoweringError> {
        let key: Box<str> = format!("i:{key}").into();
        if let Some(value) = self.constant_index_values.get(&key) {
            return Ok(*value);
        }
        let metadata = self.session.add_value_mapping(builder, element)?;
        let value =
            self.session
                .add_value_with_metadata(builder, metadata, SemanticValueKind::Constant)?;
        self.constant_index_values.insert(key, value);
        Ok(value)
    }

    /// Lower an array literal as the element stores that build it.
    ///
    /// Each element is stored as if by `$array[key] = value`, at the canonical
    /// key value a later `$array[key]` read uses. A PHP array is a value, not
    /// an object, so the literal is no allocation: the stores build an
    /// aggregate value, and the literal's own value is assigned from it once
    /// every store is done. That assignment is the event that defines the
    /// literal's value, which is where the shared container collapse lets a
    /// whole-array use -- a call argument, an element of an enclosing literal,
    /// a return -- carry the elements; an assignment to a local copies them
    /// with it. An element without a key takes the next integer key, one past
    /// the largest integer key so far (PHP manual, "Arrays"); once a computed,
    /// negative or spread key leaves that unknown, later implicit keys are
    /// stored at an unprojected index with its gap.
    #[allow(clippy::too_many_arguments)]
    fn array_creation_expression(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        entry: ProgramPointId,
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let children = runtime_expression_children(node);
        // Every element is evaluated before the array exists, so the stores
        // sit on the point after the last element.
        let terminal = self.point(builder, node, Vec::new())?;
        let metadata = self.session.add_value_mapping(builder, node)?;
        let elements = self.session.add_value_with_metadata(
            builder,
            metadata,
            SemanticValueKind::LanguageDefined("php.array_value".into()),
        )?;
        let mut next_key = Some(0_i64);
        for element in &children {
            let parts = named_children_without_comments(*element);
            let (key, value) = match parts.as_slice() {
                [value] => (None, *value),
                [key, value] => (Some(*key), *value),
                _ => {
                    return Err(PhpLoweringError::Invalid(format!(
                        "PHP array element initializer has {} operands",
                        parts.len()
                    )));
                }
            };
            if matches!(value.kind(), "variadic_unpacking" | "by_ref") {
                next_key = None;
                if value.kind() == "by_ref" {
                    self.session.record_gap(
                        builder,
                        terminal,
                        SemanticGapSubject::Point,
                        SemanticCapability::LocalFlow,
                        SemanticGapKind::Unsupported,
                        "by-reference array element binding is not lowered",
                    )?;
                }
                self.session.add_partitioned_gap(
                    builder,
                    terminal,
                    SemanticGapSubject::Value(elements),
                    SemanticCapability::IndexMemory,
                    SemanticGapImpacts::single(SemanticGapImpact::HeapWrite),
                    SemanticGapKind::Unsupported,
                    "PHP spread and by-reference array literal elements are not stored",
                )?;
                continue;
            }
            let index = match key {
                Some(key) => {
                    let index = self.index_value(builder, key)?;
                    let integer = php_constant_key(self.prepared.source(), key)
                        .map(|key| php_canonical_integer_key(&key));
                    next_key = match (next_key, integer) {
                        // A string key leaves the integer sequence alone.
                        (next, Some(None)) => next,
                        (Some(next), Some(Some(key))) if key >= 0 => {
                            key.checked_add(1).map(|after| after.max(next))
                        }
                        _ => None,
                    };
                    index
                }
                None => match next_key {
                    Some(key) => {
                        next_key = key.checked_add(1);
                        Some(self.implicit_index_value(builder, key, *element)?)
                    }
                    None => None,
                },
            };
            let location = self.session.add_memory_location(
                builder,
                terminal,
                MemoryLocationKind::Index {
                    base: elements,
                    index,
                    constant_index: None,
                    identity:
                        brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                },
            )?;
            if index.is_none() {
                self.add_dynamic_index_gap(
                    builder,
                    terminal,
                    location,
                    if key.is_some() {
                        "PHP computed array literal key identity is not proven"
                    } else {
                        "PHP array literal element follows a key that leaves its implicit key unknown"
                    },
                )?;
            }
            let value = self.expression_value(
                builder,
                value,
                expression_value_kind(self.prepared.source(), value),
            )?;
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
        self.append_effect(
            builder,
            terminal,
            SemanticEffect::Assignment {
                target: result,
                value: elements,
            },
        )?;
        self.session.add_target_edge(builder, terminal, next)?;
        self.schedule_expressions(
            builder,
            entry,
            &children,
            EdgeTarget::normal(terminal),
            scope,
            stack,
        )
    }

    fn add_field_identity_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
    ) -> Result<(), PhpLoweringError> {
        self.session.add_unknown_field_identity_gap(
            builder,
            point,
            location,
            "PHP property occurrence is structured, but the class that declares it is not resolved",
        )
    }

    fn add_dynamic_index_gap(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        location: MemoryLocationId,
        detail: &str,
    ) -> Result<(), PhpLoweringError> {
        self.session
            .add_unprojected_index_gap(builder, point, location, detail)
    }

    /// The memory location a place names, plus its own identity gaps.
    fn memory_location(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        place: &PhpPlace<'tree>,
    ) -> Result<(MemoryLocationId, MemoryAccessKind), PhpLoweringError> {
        match place {
            PhpPlace::Field { object, name } => {
                let base = self.expression_value(
                    builder,
                    *object,
                    expression_value_kind(self.prepared.source(), *object),
                )?;
                let (member, resolved) = self.memory_member_locator(*object, *name)?;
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
            PhpPlace::Element { object, key } => {
                let base = self.expression_value(
                    builder,
                    *object,
                    expression_value_kind(self.prepared.source(), *object),
                )?;
                let index = match key {
                    Some(key) => self.index_value(builder, *key)?,
                    None => None,
                };
                let location = self.session.add_memory_location(
                    builder,
                    point,
                    MemoryLocationKind::Index {
                        base,
                        index,
                        constant_index: None,
                        identity: brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Element,
                    },
                )?;
                if index.is_none() {
                    self.add_dynamic_index_gap(
                        builder,
                        point,
                        location,
                        if key.is_some() {
                            "PHP computed element key identity is not proven"
                        } else {
                            "PHP append writes an element whose key the source does not state"
                        },
                    )?;
                }
                Ok((location, MemoryAccessKind::Index))
            }
        }
    }

    /// The runtime protocols an access to this place may still reach.
    ///
    /// A settled access publishes only the implicit-abort claim, `Unsupported`
    /// on a `Point` subject, which is the shape the shared discharge closes
    /// when no handler or cleanup body runs user code (#1952). An unsettled
    /// one keeps the magic-dispatch pair it published before.
    fn emit_access_dispatch_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        place: &PhpPlace<'tree>,
    ) -> Result<(), PhpLoweringError> {
        if !self.access_is_closed(place) {
            return self.add_magic_dispatch_gaps(builder, point, php_place_detail(place));
        }
        if matches!(place, PhpPlace::Element { .. }) {
            // A missing element of a PHP array is a warning and a null read,
            // not an abort, and an array is not an object, so nothing else
            // remains.
            return Ok(());
        }
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unsupported,
            "PHP property access may abort on a null base",
        )
    }

    /// Lower `place = value` into a real store, and answer what the statement
    /// still evaluates. The target node itself is deliberately absent: reading
    /// it would publish a load of the very location the statement writes.
    fn emit_memory_store(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        place: &PhpPlace<'tree>,
        value: ValueId,
        right: Node<'tree>,
    ) -> Result<Vec<Node<'tree>>, PhpLoweringError> {
        let (location, kind) = self.memory_location(builder, point, place)?;
        self.emit_access_dispatch_gaps(builder, point, place)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryStore {
                kind,
                location,
                value,
            },
        )?;
        let mut evaluations = match place {
            PhpPlace::Field { object, .. } => vec![*object],
            PhpPlace::Element { object, key } => {
                let mut evaluations = vec![*object];
                evaluations.extend(*key);
                evaluations
            }
        };
        evaluations.push(right);
        Ok(evaluations)
    }

    /// Lower a read of `place` into a real load whose result is the access
    /// expression's own value.
    fn emit_memory_load(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        place: &PhpPlace<'tree>,
        node: Node<'tree>,
    ) -> Result<(), PhpLoweringError> {
        let result = self.expression_value(
            builder,
            node,
            expression_value_kind(self.prepared.source(), node),
        )?;
        let (location, kind) = self.memory_location(builder, point, place)?;
        self.emit_access_dispatch_gaps(builder, point, place)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::MemoryLoad {
                kind,
                location,
                result,
            },
        )
    }

    /// Lower what one `foreach` iteration binds.
    ///
    /// An iteration reads an element of the collection, so the loop variable
    /// is loaded from the collection's any-element cell. That wildcard is not
    /// an approximation here the way an unpinned subscript is one: the loop
    /// visits every element, so the cell it reads is exactly all of them, and
    /// the load publishes no index-identity gap. The key side is loaded from
    /// the same cell, which over-approximates -- a key carries at most what
    /// the collection carries -- and never removes a path.
    fn emit_foreach_binding(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        point: ProgramPointId,
        iterable: Node<'tree>,
    ) -> Result<(), PhpLoweringError> {
        let (targets, unlowered) = php_foreach_targets(node);
        if unlowered {
            self.session.record_gap(
                builder,
                point,
                SemanticGapSubject::Point,
                SemanticCapability::Assignments,
                SemanticGapKind::Unsupported,
                "PHP foreach by-reference and destructuring targets are not lowered",
            )?;
        }
        let slots = targets
            .into_iter()
            .filter_map(|target| {
                let name = php_variable_name(self.prepared.source(), target);
                self.local_declaration_value(name, target.start_byte())
                    .or_else(|| self.binding_value(name).map(|(value, _)| value))
            })
            .collect::<Vec<_>>();
        if slots.is_empty() {
            return Ok(());
        }
        let base = self.expression_value(
            builder,
            iterable,
            expression_value_kind(self.prepared.source(), iterable),
        )?;
        let location = self.session.add_memory_location(
            builder,
            point,
            MemoryLocationKind::Index {
                base,
                index: None,
                constant_index: None,
                identity:
                    brokk_bifrost_analysis::analyzer::semantic::IndexedLocationIdentity::Aggregate,
            },
        )?;
        for result in slots {
            self.append_effect(
                builder,
                point,
                SemanticEffect::MemoryLoad {
                    kind: MemoryAccessKind::Index,
                    location,
                    result,
                },
            )?;
        }
        Ok(())
    }

    fn add_magic_dispatch_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        operation: &str,
    ) -> Result<(), PhpLoweringError> {
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::Calls,
            SemanticGapKind::Unknown,
            &format!("{operation} may invoke magic methods or runtime protocols"),
        )?;
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::ExceptionalControlFlow,
            SemanticGapKind::Unknown,
            &format!("{operation} failures and implicit exceptions are not lowered"),
        )
    }

    fn note_unspecified_evaluation_order(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        node: Node<'tree>,
        evaluations: &[Node<'tree>],
    ) -> Result<(), PhpLoweringError> {
        if evaluations.len() < 2
            || !matches!(
                node.kind(),
                "binary_expression"
                    | "assignment_expression"
                    | "augmented_assignment_expression"
                    | "reference_assignment_expression"
            )
        {
            return Ok(());
        }
        self.session.record_gap(
            builder,
            point,
            SemanticGapSubject::Point,
            SemanticCapability::NormalControlFlow,
            SemanticGapKind::Unknown,
            "PHP does not generally specify multi-operand evaluation order; the rendered sequence is a deterministic approximation",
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
    ) -> Result<(), PhpLoweringError> {
        let entries = children
            .iter()
            .map(|child| self.point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.schedule_statements_with_entries(
            builder, entry, children, &entries, next, scope, stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_statements_with_entries(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        entries: &[ProgramPointId],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        debug_assert_eq!(children.len(), entries.len());
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        let dead_start = children
            .iter()
            .position(|child| statement_is_directly_abrupt(*child))
            .and_then(|index| (index + 1 < children.len()).then_some(index + 1));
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
            self.controls.insert(dead_scope, Box::default());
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

    fn schedule_expressions(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        self.schedule_expressions_with_first_chain_short_circuit(
            builder, entry, children, next, scope, None, stack,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn schedule_expressions_with_first_chain_short_circuit(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        entry: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        first_chain_short_circuit: Option<ProgramPointId>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, entry, next);
        }
        let entries = children
            .iter()
            .map(|child| self.point(builder, *child, Vec::new()))
            .collect::<Result<Vec<_>, _>>()?;
        self.session
            .add_target_edge(builder, entry, EdgeTarget::normal(entries[0]))?;
        schedule_sequential_work(
            stack,
            children,
            &entries,
            next,
            scope,
            |index, node, entry, next, scope| Work::Expression {
                node,
                entry,
                next,
                scope,
                chain_short_circuit: (index == 0).then_some(first_chain_short_circuit).flatten(),
            },
        );
        Ok(())
    }

    fn schedule_expressions_from_first(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        first: ProgramPointId,
        children: &[Node<'tree>],
        next: EdgeTarget,
        scope: ScopeFrameId,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        if children.is_empty() {
            return self.session.add_target_edge(builder, first, next);
        }
        let mut entries = Vec::with_capacity(children.len());
        entries.push(first);
        for child in &children[1..] {
            entries.push(self.point(builder, *child, Vec::new())?);
        }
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
                chain_short_circuit: None,
            },
        );
        Ok(())
    }

    fn push_loop_scope(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        parent: ScopeFrameId,
        break_target: EdgeTarget,
        continue_target: ProgramPointId,
        continue_edge_kind: ControlEdgeKind,
    ) -> Result<ScopeFrameId, PhpLoweringError> {
        let label = self.next_control_label();
        let scope = builder.push_scope(
            Some(parent),
            ScopeBinding::Loop {
                label: Some(label.clone()),
                break_target: break_target.point,
                break_edge_kind: break_target.kind,
                continue_target,
                continue_edge_kind,
            },
        )?;
        self.extend_controls(
            parent,
            scope,
            PhpControlFrame {
                label,
                kind: PhpControlKind::Loop,
            },
        );
        Ok(scope)
    }

    fn push_switch_scope(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        parent: ScopeFrameId,
        break_target: EdgeTarget,
    ) -> Result<ScopeFrameId, PhpLoweringError> {
        let label = self.next_control_label();
        let scope = builder.push_scope(
            Some(parent),
            ScopeBinding::Breakable {
                label: Some(label.clone()),
                accepts_unlabeled: true,
                break_target: break_target.point,
                break_edge_kind: break_target.kind,
            },
        )?;
        self.extend_controls(
            parent,
            scope,
            PhpControlFrame {
                label,
                kind: PhpControlKind::Switch,
            },
        );
        Ok(scope)
    }

    fn next_control_label(&mut self) -> Box<str> {
        let label = format!("<php-control-{}>", self.next_control_label).into_boxed_str();
        self.next_control_label += 1;
        label
    }

    fn copy_controls(&mut self, parent: ScopeFrameId, child: ScopeFrameId) {
        self.controls.insert(
            child,
            brokk_bifrost_semantic::analyzer::semantic::lowering::copy_scope_frames(
                &self.controls,
                parent,
            ),
        );
    }

    fn extend_controls(
        &mut self,
        parent: ScopeFrameId,
        child: ScopeFrameId,
        frame: PhpControlFrame,
    ) {
        self.controls.insert(
            child,
            brokk_bifrost_semantic::analyzer::semantic::lowering::extend_scope_frames(
                &self.controls,
                parent,
                frame,
            ),
        );
    }

    fn abrupt(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        from: ProgramPointId,
        scope: ScopeFrameId,
        kind: CompletionKind,
        label: Option<&str>,
        stack: &mut Vec<Work<'tree>>,
    ) -> Result<(), PhpLoweringError> {
        let Some(route) =
            builder.resolve_completion(scope, &CompletionRequest::new(kind, label))?
        else {
            if matches!(kind, CompletionKind::Break | CompletionKind::Continue) {
                return self.session.add_unmatched_completion_gap(
                    builder,
                    from,
                    kind,
                    if label.is_some() {
                        SemanticCapability::NonLocalControl
                    } else {
                        SemanticCapability::NormalControlFlow
                    },
                );
            }
            return Err(PhpLoweringError::Invalid(format!(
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
    ) -> Result<(), PhpLoweringError> {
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
        self.session.add_target_edge(builder, from, plan.target())
    }

    fn resolution_gaps(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        callee: ValueId,
        call_site: CallSiteId,
        resolution: &CallableTargetResolution,
    ) -> Result<(), PhpLoweringError> {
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

    fn callable_reference(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        result: ValueId,
        kind: CallableReferenceKind,
        targets: CallableTargetResolution,
        bound_receiver: Option<ValueId>,
    ) -> Result<(), PhpLoweringError> {
        let metadata = self.metadata(point)?;
        self.append_effect(
            builder,
            point,
            SemanticEffect::CallableReference {
                result,
                callable: CallableValue {
                    kind,
                    targets,
                    target_evidence: metadata.evidence,
                    bound_receiver,
                    environment: None,
                },
            },
        )
    }

    fn point(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        node: Node<'tree>,
        effects: Vec<SemanticEffect>,
    ) -> Result<ProgramPointId, PhpLoweringError> {
        self.session.add_node_point(builder, node, effects)
    }

    fn metadata(&self, point: ProgramPointId) -> Result<PointMetadata, PhpLoweringError> {
        self.session.metadata(point)
    }

    fn value(
        &mut self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        kind: SemanticValueKind,
    ) -> Result<ValueId, PhpLoweringError> {
        self.session.add_value(builder, point, kind)
    }

    fn append_effect(
        &self,
        builder: &mut ProcedureCfgBuilder,
        point: ProgramPointId,
        effect: SemanticEffect,
    ) -> Result<(), PhpLoweringError> {
        self.session.append_effect(builder, point, effect)
    }
}

/// These results contain no operand data, even when evaluation invokes user code.
fn php_operator_result_is_data_free(source: &str, node: Node<'_>) -> bool {
    match node.kind() {
        "binary_expression" => node
            .child_by_field_name("operator")
            .is_some_and(|operator| {
                matches!(
                    operator.kind(),
                    "==" | "!="
                        | "<>"
                        | "==="
                        | "!=="
                        | "<"
                        | "<="
                        | ">"
                        | ">="
                        | "<=>"
                        | "instanceof"
                        | "xor"
                        | "and"
                        | "or"
                        | "&&"
                        | "||"
                )
            }),
        "unary_op_expression" => php_logical_not_operand(node).is_some(),
        "cast_expression" => node
            .child_by_field_name("type")
            .and_then(|ty| nonempty_node_text(source, ty))
            .is_some_and(|ty| {
                ty.eq_ignore_ascii_case("bool") || ty.eq_ignore_ascii_case("boolean")
            }),
        _ => false,
    }
}

fn php_short_circuit_operator(node: Node<'_>) -> Option<&'static str> {
    let operator = node.child_by_field_name("operator")?;
    match operator.kind() {
        "&&" => Some("&&"),
        "and" => Some("and"),
        "||" => Some("||"),
        "or" => Some("or"),
        "??" => Some("??"),
        _ => None,
    }
}

// Inspect only values forwarded into the enclosing expression, never tests or
// match subjects. Boolean short-circuit expressions still lack result joins.
fn php_contains_opaque_boolean_join(node: Node<'_>) -> Result<bool, PhpLoweringError> {
    let mut pending = vec![node];
    while let Some(node) = pending.pop() {
        let node = peel_php_condition_parentheses(node);
        match node.kind() {
            "conditional_expression" => {
                pending.push(
                    node.child_by_field_name("body")
                        .unwrap_or(required_field(node, "condition")?),
                );
                pending.push(required_field(node, "alternative")?);
            }
            "binary_expression" => match php_short_circuit_operator(node) {
                Some("&&" | "and" | "||" | "or") => return Ok(true),
                Some("??") => {
                    pending.push(required_field(node, "left")?);
                    pending.push(required_field(node, "right")?);
                }
                _ => {}
            },
            "match_expression" => {
                let body = required_field(node, "body")?;
                for arm in named_children_without_comments(body) {
                    pending.push(required_field(arm, "return_expression")?);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

/// The operand of a logical negation, or `None` when the node is any other
/// unary operator.
fn php_logical_not_operand(node: Node<'_>) -> Option<Node<'_>> {
    if node.kind() != "unary_op_expression" {
        return None;
    }
    let operator = node.child_by_field_name("operator")?;
    (operator.kind() == "!")
        .then(|| node.child_by_field_name("argument"))
        .flatten()
}

/// The value a PHP boolean literal names.
///
/// PHP spells both constants case-insensitively, so `FALSE` and `False` are
/// the same literal as `false`; the grammar folds every spelling into one
/// `boolean` node whose token text is the only thing that distinguishes them.
fn php_boolean_literal_value(source: &str, node: Node<'_>) -> Option<bool> {
    if node.kind() != "boolean" {
        return None;
    }
    let text = node_text(source, node)?;
    if text.eq_ignore_ascii_case("true") {
        Some(true)
    } else if text.eq_ignore_ascii_case("false") {
        Some(false)
    } else {
        None
    }
}

fn peel_php_condition_parentheses(mut node: Node<'_>) -> Node<'_> {
    while matches!(
        node.kind(),
        "parenthesized_expression" | "error_suppression_expression"
    ) {
        let Some(inner) = first_runtime_named_child(node) else {
            break;
        };
        node = inner;
    }
    node
}

/// The exact scalar value kind of a PHP integer, Boolean, or null literal.
/// PHP integer literals use the platform signed integer range; a spelling
/// outside that range is left as a generic constant because PHP promotes it
/// to a floating value at runtime. Parentheses and unary minus are structural
/// wrappers, so they are peeled without inspecting source delimiters.
fn php_scalar_literal_value_kind(source: &str, mut node: Node<'_>) -> Option<SemanticValueKind> {
    let mut negative = false;
    loop {
        match node.kind() {
            "parenthesized_expression" | "error_suppression_expression" => {
                node = first_runtime_named_child(node)?;
            }
            "unary_op_expression"
                if node
                    .child_by_field_name("operator")
                    .is_some_and(|operator| operator.kind() == "-") =>
            {
                negative = !negative;
                node = node.child_by_field_name("argument")?;
            }
            _ => break,
        }
    }
    match node.kind() {
        "integer" => {
            let value = php_integer_literal(nonempty_node_text(source, node)?)?;
            let value = if negative {
                value.checked_neg()?
            } else {
                value
            };
            Some(SemanticValueKind::SignedInteger(i128::from(value)))
        }
        "boolean" => (!negative)
            .then(|| php_boolean_literal_value(source, node))
            .flatten()
            .map(SemanticValueKind::Boolean),
        "null" if !negative => Some(SemanticValueKind::Null),
        _ => None,
    }
}

/// Negating a numeric literal cannot dispatch user code or throw.
fn php_is_negated_numeric_literal(node: Node<'_>) -> bool {
    node.kind() == "unary_op_expression"
        && node
            .child_by_field_name("operator")
            .is_some_and(|operator| operator.kind() == "-")
        && node
            .child_by_field_name("argument")
            .is_some_and(|argument| {
                matches!(
                    peel_php_condition_parentheses(argument).kind(),
                    "integer" | "float"
                )
            })
}

/// Recognize scalar literal syntax without changing the exact value facts
/// exposed by `php_scalar_literal_value_kind` to the scalar solver.
fn php_is_pure_scalar_literal(source: &str, node: Node<'_>) -> bool {
    let node = peel_php_condition_parentheses(node);
    if node.kind() == "unary_op_expression" {
        return php_is_negated_numeric_literal(node);
    }
    if php_scalar_literal_value_kind(source, node).is_some() {
        return true;
    }
    match node.kind() {
        // An integer outside the platform range is still a scalar in PHP.
        "integer" | "float" | "string" => true,
        "encapsed_string" => named_children(node)
            .iter()
            .all(|part| matches!(part.kind(), "string_content" | "escape_sequence")),
        _ => false,
    }
}

/// The constant value of a condition, when its parenthesis and `!` wrappers
/// bottom out in a boolean literal.
///
/// The wrappers are peeled through tree-sitter structure -- a named child for
/// the parentheses, the `operator` and `argument` fields for the negation --
/// so a shape this does not recognize stays a real decision rather than a
/// guessed constant.
fn php_folded_boolean_constant(source: &str, node: Node<'_>) -> Option<bool> {
    let mut cursor = node;
    let mut negated = false;
    loop {
        match cursor.kind() {
            "parenthesized_expression" | "error_suppression_expression" => {
                cursor = first_runtime_named_child(cursor)?;
            }
            "unary_op_expression" => {
                cursor = php_logical_not_operand(cursor)?;
                negated = !negated;
            }
            _ => break,
        }
    }
    php_boolean_literal_value(source, cursor).map(|value| value != negated)
}

fn statement_is_directly_abrupt(node: Node<'_>) -> bool {
    match node.kind() {
        "return_statement" | "break_statement" | "continue_statement" | "goto_statement"
        | "exit_statement" => true,
        "expression_statement" => first_named_child(node).is_some_and(|expression| {
            matches!(expression.kind(), "throw_expression" | "exit_statement")
        }),
        _ => false,
    }
}

fn declaration_initializers(node: Node<'_>) -> Vec<Node<'_>> {
    let mut initializers = Vec::new();
    let mut stack = named_children(node);
    while let Some(current) = stack.pop() {
        if is_callable_kind(current.kind()) || current.kind() == "property_hook_list" {
            continue;
        }
        if current.kind() == "const_element" {
            if let Some(value) = current.child_by_field_name("value").or_else(|| {
                named_children(current)
                    .into_iter()
                    .filter(|child| !is_comment_kind(child.kind()))
                    .nth(1)
            }) {
                initializers.push(value);
            }
            continue;
        }
        if current.kind() == "property_initializer" {
            initializers.extend(runtime_expression_children(current));
            continue;
        }
        if matches!(
            current.kind(),
            "assignment_expression" | "property_element" | "static_variable_declaration"
        ) && let Some(value) = current
            .child_by_field_name("value")
            .or_else(|| current.child_by_field_name("right"))
        {
            initializers.push(value);
            continue;
        }
        stack.extend(named_children(current));
    }
    initializers.sort_unstable_by_key(Node::start_byte);
    initializers
}

pub(crate) fn is_first_class_callable(node: Node<'_>) -> bool {
    call_arguments_node(node).is_some_and(|arguments| {
        // `f(/* c */ ...)` is still first-class.
        let arguments = named_children_without_comments(arguments);
        matches!(arguments.as_slice(), [argument] if argument.kind() == "variadic_placeholder")
    })
}

/// The argument count of a call written with positional arguments only.
///
/// A named argument, a spread, a by-reference argument or the first-class
/// callable form `f(...)` binds its actuals to formals by more than position,
/// so it has no positional arity to name.
pub(crate) fn php_positional_call_arity(call: Node<'_>) -> Option<u32> {
    if is_first_class_callable(call) {
        return None;
    }
    let arguments = call_arguments(call);
    arguments
        .iter()
        .all(|argument| php_call_argument_shape(*argument) == PhpCallArgumentShape::Positional)
        .then(|| u32::try_from(arguments.len()).ok())
        .flatten()
}

fn call_arguments(node: Node<'_>) -> Vec<Node<'_>> {
    call_arguments_node(node)
        .map(named_children)
        .unwrap_or_default()
        .into_iter()
        .filter(|argument| {
            argument.kind() != "variadic_placeholder" && !is_comment_kind(argument.kind())
        })
        .collect()
}

fn call_arguments_node(node: Node<'_>) -> Option<Node<'_>> {
    child_by_field_or_named_child_of_kinds(node, "arguments", &["arguments"]).or_else(|| {
        (node.kind() == "object_creation_expression")
            .then(|| first_named_child_of_kind(node, "anonymous_class"))
            .flatten()
            .and_then(|class| first_named_child_of_kind(class, "arguments"))
    })
}

fn php_callable_anchor(node: Node<'_>) -> Option<Node<'_>> {
    match node.kind() {
        "function_call_expression" => node.child_by_field_name("function"),
        "member_call_expression" | "nullsafe_member_call_expression" | "scoped_call_expression" => {
            node.child_by_field_name("name")
        }
        "object_creation_expression" => php_object_creation_type(node),
        _ => None,
    }
}

fn php_symbol_table_function(source: &str, node: Node<'_>) -> bool {
    if node.kind() != "function_call_expression" {
        return false;
    }
    let Some(anchor) = php_callable_anchor(node) else {
        return false;
    };
    let Some(name) = node_text(source, anchor) else {
        return false;
    };
    matches!(
        name.rsplit('\\').next(),
        Some(name) if name.eq_ignore_ascii_case("extract") || name.eq_ignore_ascii_case("compact") || name.eq_ignore_ascii_case("get_defined_vars")
    )
}

fn php_closure_captures_by_reference(node: Node<'_>) -> bool {
    node.kind() == "anonymous_function"
        && named_children(node)
            .into_iter()
            .find(|child| child.kind() == "anonymous_function_use_clause")
            .is_some_and(|use_clause| {
                has_direct_named_child(use_clause, "by_ref")
                    || has_direct_named_child(use_clause, "reference_modifier")
                    || has_direct_token(use_clause, "&")
            })
}

fn php_object_creation_type(node: Node<'_>) -> Option<Node<'_>> {
    node.child_by_field_name("class")
        .or_else(|| object_creation_type(node))
}

fn call_operand_evaluations(node: Node<'_>) -> Vec<Node<'_>> {
    let mut evaluations = callable_reference_evaluations(node);
    evaluations.extend(call_arguments(node));
    evaluations
}

fn callable_reference_evaluations(node: Node<'_>) -> Vec<Node<'_>> {
    match node.kind() {
        "function_call_expression" => node.child_by_field_name("function").into_iter().collect(),
        "member_call_expression" | "nullsafe_member_call_expression" => {
            let mut values = Vec::new();
            if let Some(object) = node.child_by_field_name("object") {
                values.push(object);
            }
            if let Some(name) = node.child_by_field_name("name")
                && is_dynamic_name(name)
            {
                values.push(name);
            }
            values
        }
        "scoped_call_expression" => {
            let mut values = Vec::new();
            if let Some(scope) = node
                .child_by_field_name("scope")
                .filter(|scope| class_scope_requires_runtime_evaluation(*scope))
            {
                values.push(scope);
            }
            if let Some(name) = node.child_by_field_name("name")
                && is_dynamic_name(name)
            {
                values.push(name);
            }
            values
        }
        "object_creation_expression" => named_children(node)
            .into_iter()
            .filter(|child| {
                child.kind() != "arguments"
                    && child.kind() != "anonymous_class"
                    && !is_modifier_or_type_syntax(child.kind())
                    && class_scope_requires_runtime_evaluation(*child)
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn runtime_class_dispatch_scope(source: &str, node: Node<'_>) -> bool {
    let scope = match node.kind() {
        "scoped_call_expression" => node.child_by_field_name("scope"),
        "object_creation_expression" => node.child_by_field_name("class").or_else(|| {
            named_children(node).into_iter().find(|child| {
                child.kind() == "relative_scope"
                    || (!matches!(child.kind(), "arguments" | "anonymous_class")
                        && !is_modifier_or_type_syntax(child.kind()))
            })
        }),
        _ => None,
    };
    let Some(scope) = scope else {
        return false;
    };
    let text = node_text(source, scope);
    if text.is_some_and(|text| text.eq_ignore_ascii_case("static")) {
        return true;
    }
    match scope.kind() {
        "name" | "qualified_name" => false,
        "relative_scope" => false, // `self` and `parent`; `static` was handled above.
        _ => true,
    }
}

fn class_scope_requires_runtime_evaluation(scope: Node<'_>) -> bool {
    !matches!(scope.kind(), "name" | "qualified_name" | "relative_scope")
}

fn nullsafe_call_tail(node: Node<'_>) -> Vec<Node<'_>> {
    let mut values = Vec::new();
    if let Some(name) = node.child_by_field_name("name")
        && is_dynamic_name(name)
    {
        values.push(name);
    }
    values.extend(call_arguments(node));
    values
}

fn nullsafe_callable_reference_tail(node: Node<'_>) -> Vec<Node<'_>> {
    node.child_by_field_name("name")
        .filter(|name| is_dynamic_name(*name))
        .into_iter()
        .collect()
}

fn is_dynamic_name(node: Node<'_>) -> bool {
    node.kind() != "name"
}

fn runtime_expression_children(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| child_is_runtime(node, *child))
        .collect()
}

fn child_is_runtime(parent: Node<'_>, child: Node<'_>) -> bool {
    if is_comment_kind(child.kind())
        || is_modifier_or_type_syntax(child.kind())
        || child.kind() == "anonymous_class"
        || child.kind() == "property_hook_list"
    {
        return false;
    }
    for field in ["attributes", "parameters", "return_type", "type"] {
        if field_matches(parent, field, child) {
            return false;
        }
    }
    if field_matches(parent, "name", child) {
        return is_dynamic_name(child);
    }
    if field_matches(parent, "body", child) && is_callable_kind(parent.kind()) {
        return false;
    }
    true
}

fn is_modifier_or_type_syntax(kind: &str) -> bool {
    matches!(
        kind,
        "attribute_list"
            | "abstract_modifier"
            | "final_modifier"
            | "readonly_modifier"
            | "static_modifier"
            | "var_modifier"
            | "visibility_modifier"
            | "reference_modifier"
            | "by_ref"
            | "formal_parameters"
            | "simple_parameter"
            | "variadic_parameter"
            | "property_promotion_parameter"
            | "type"
            | "type_list"
            | "bottom_type"
            | "named_type"
            | "optional_type"
            | "union_type"
            | "intersection_type"
            | "primitive_type"
            | "relative_scope"
    )
}

fn is_callable_kind(kind: &str) -> bool {
    matches!(
        kind,
        "function_definition"
            | "method_declaration"
            | "anonymous_function"
            | "arrow_function"
            | "property_hook"
    )
}

pub(crate) fn is_nested_php_declaration_boundary_kind(kind: &str) -> bool {
    is_callable_kind(kind)
        || matches!(
            kind,
            "class_declaration"
                | "interface_declaration"
                | "trait_declaration"
                | "enum_declaration"
                | "declaration_list"
        )
}

fn is_nested_php_declaration_boundary(node: Node<'_>) -> bool {
    is_nested_php_declaration_boundary_kind(node.kind())
}

fn is_statement_or_error(node: Node<'_>) -> bool {
    is_statement_kind(node.kind()) || node.is_error()
}

fn is_statement_kind(kind: &str) -> bool {
    matches!(
        kind,
        "compound_statement"
            | "colon_block"
            | "expression_statement"
            | "return_statement"
            | "break_statement"
            | "continue_statement"
            | "if_statement"
            | "while_statement"
            | "do_statement"
            | "for_statement"
            | "foreach_statement"
            | "switch_statement"
            | "try_statement"
            | "goto_statement"
            | "named_label_statement"
            | "echo_statement"
            | "unset_statement"
            | "global_declaration"
            | "function_static_declaration"
            | "static_variable_declaration"
            | "declare_statement"
            | "const_declaration"
            | "property_declaration"
            | "function_definition"
            | "class_declaration"
            | "interface_declaration"
            | "trait_declaration"
            | "enum_declaration"
            | "namespace_definition"
            | "namespace_use_declaration"
            | "empty_statement"
            | "exit_statement"
    )
}

/// Procedure syntax roles for the PHP lowering. Declarations of functions,
/// classes, constants and namespaces are not statements at their position;
/// `foreach` iterates and is not a conditional loop.
pub(crate) const PROCEDURE_SYNTAX_ROLES:
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles =
    brokk_bifrost_analysis::analyzer::languages::ProcedureSyntaxRoles {
        statement_kind: php_statement_kind,
        loop_site: |node| {
            use brokk_bifrost_analysis::analyzer::loop_facts::LoopKind;

            use brokk_bifrost_analysis::analyzer::loop_facts::LoopSyntax;
            let kind = match node.kind() {
                "while_statement" => LoopKind::While,
                "do_statement" => LoopKind::Do,
                "for_statement" => LoopKind::For,
                _ => return None,
            };
            let body = match kind {
                LoopKind::For => match children_by_field_name(node, "body").as_slice() {
                    [body] => Some(*body),
                    _ => None,
                },
                _ => node.child_by_field_name("body"),
            };
            Some(LoopSyntax {
                kind,
                body,
                condition: node.child_by_field_name("condition"),
            })
        },
        loop_site_with_source: None,
        procedure_matches: |kind, node| match kind {
            ProcedureKind::Initializer => node.kind() == "program",
            _ => is_php_procedure_node(node),
        },
        nested_procedure: |node| {
            is_php_procedure_node(node)
                || matches!(
                    node.kind(),
                    "class_declaration"
                        | "interface_declaration"
                        | "trait_declaration"
                        | "enum_declaration"
                        | "declaration_list"
                )
        },
    };

fn is_php_procedure_node(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_definition"
            | "method_declaration"
            | "anonymous_function"
            | "arrow_function"
            | "property_hook"
    )
}

fn php_statement_kind(node: Node<'_>) -> Option<&'static str> {
    Some(match node.kind() {
        "compound_statement" | "colon_block" => "block",
        "expression_statement" | "echo_statement" | "unset_statement" => "expression",
        "return_statement" => "return",
        "break_statement" => "break",
        "continue_statement" => "continue",
        "goto_statement" => "goto",
        "named_label_statement" => "labeled",
        "if_statement" => "if",
        "while_statement" => "while",
        "do_statement" => "do",
        "for_statement" => "for",
        "foreach_statement" => "enhanced_for",
        "switch_statement" => "switch",
        "try_statement" => "try",
        "exit_statement" => "throw",
        "empty_statement" => "empty",
        _ => return None,
    })
}

fn first_runtime_named_child(node: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::tree_walk::first_named_child_matching(node, |child| {
        child_is_runtime(node, child)
    })
}

/// The named children that are program text rather than commentary.
///
/// A `comment` is a tree-sitter extra, so the grammar admits one between any
/// two children of any node and makes it a *named* child there. Every other
/// child walk in this file already screens its children by kind -- statements
/// through [`is_statement_kind`], switch bodies through their two case kinds,
/// expression operands through [`child_is_runtime`] -- so only a walk over a
/// list the grammar states exhaustively needs this. A match body is such a
/// list: reading a comment in one as an arm asked it for a `return_expression`
/// it cannot have, and the resulting lowering failure cost the whole file its
/// semantics.
fn named_children_without_comments(node: Node<'_>) -> Vec<Node<'_>> {
    named_children(node)
        .into_iter()
        .filter(|child| !is_comment_kind(child.kind()))
        .collect()
}

fn has_direct_named_child(node: Node<'_>, kind: &str) -> bool {
    first_named_child_of_kind(node, kind).is_some()
}

use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;

fn is_comment_kind(kind: &str) -> bool {
    matches!(kind, "comment" | "php_tag" | "text")
}

fn required_field<'tree>(node: Node<'tree>, field: &str) -> Result<Node<'tree>, PhpLoweringError> {
    brokk_bifrost_semantic::analyzer::semantic::lowering::required_field_or_else(
        node,
        field,
        missing_field,
    )
}

fn php_variable_name<'source>(source: &'source str, node: Node<'_>) -> &'source str {
    brokk_bifrost_php::graph::syntax::variable_identifier(node, source)
}

fn normalize_php_name(name: &str) -> &str {
    name.trim_start_matches('$')
}

/// What one class-like declaration in this file states about its own members.
///
/// PHP resolves `$o->name` by the property's name at run time, so a memory
/// location is identified by the object plus that name. The declaration is
/// still what gives the name a stable identity across the procedures of a
/// file, which is why the anchor is recorded here rather than at each
/// occurrence.
#[derive(Debug, Default)]
struct PhpClassFacts {
    /// Where each property this class declares is written down. A name the
    /// class states more than once collapses to `None`: the occurrence alone
    /// no longer picks a declaration.
    properties: HashMap<Box<str>, Option<SourceAnchor>>,
    /// The class each typed property holds, so a nested access path can name
    /// the next class in the chain.
    property_classes: HashMap<Box<str>, Box<str>>,
    /// Whether an access to a declared property of this class is settled by
    /// the declaration alone. A magic accessor, a trait use, a supertype, or
    /// an implemented interface can all introduce behaviour this file does not
    /// state, so any of them reopens the question.
    access_is_closed: bool,
    /// Whether this class's own body runs nothing when an instance is
    /// released: this file states the class in full, it uses no trait, and it
    /// declares no `__destruct`. This is only the class's own contribution --
    /// what its properties hold is settled separately.
    owns_no_release_code: bool,
    /// Whether some declared property may hold an object this file cannot
    /// follow. An untyped property, a namespace-qualified or otherwise
    /// unresolved type, a nullable object, a union, an intersection, an
    /// array, `object`, `mixed`, `iterable`, `callable`, `self`, and
    /// `static` all qualify: any of them can hold something whose release
    /// runs a destructor this file never sees.
    holds_unfollowable: bool,
    /// The in-file classes this class's properties hold. Releasing an
    /// instance releases them too, so each must itself be release-closed.
    released_classes: Vec<Box<str>>,
    /// Whether releasing an instance of this class runs no user code at all.
    /// Settled by [`php_resolve_lifetime_closure`] once every class in the
    /// file is known, because the answer depends on what the properties hold.
    lifetime_is_closed: bool,
}

type PhpClassInventory = HashMap<Box<str>, PhpClassFacts>;

/// Whether this method name is one of PHP's property-access magic hooks.
fn php_property_magic_method(name: &str) -> bool {
    matches!(
        name,
        "__get" | "__set" | "__isset" | "__unset" | "__call" | "__callStatic"
    )
}

/// The class an occurrence names, when the occurrence names one this file can
/// be sure of.
///
/// Only a bare `name` answers. A `qualified_name` states a namespace path, and
/// this intrafile lowering resolves no `namespace` statement and no `use`
/// import, so it can prove neither that `\Vendor\Holder` is the `class Holder`
/// declared here nor that it is not. Binding the local class's facts to it
/// would hand a foreign class the local declaration's property anchors and,
/// worse, its "declares no `__get`" claim -- suppressing a magic-dispatch gap
/// for a class that may well declare one. An unresolved name keeps those gaps,
/// which is the answer that cannot be wrong.
fn php_unqualified_class_name<'source>(
    source: &'source str,
    node: Node<'_>,
) -> Option<&'source str> {
    if node.kind() != "name" {
        return None;
    }
    nonempty_node_text(source, node)
}

/// Whether the handlers of the dispatcher `dispatcher` catch every exception,
/// for the guarded-path analysis.
///
/// PHP's exception root is the `Throwable` interface, so a catch clause with a
/// globally qualified `\Throwable` catches every exception, including an
/// `Error`. Class names are case-insensitive, so `\throwable` and `\THROWABLE`
/// name the same interface. The unqualified spelling is resolved against the
/// current namespace and imports, so it is not proof of the global interface
/// and stays non-exhaustive here. A union that includes `\Throwable` is
/// exhaustive.
pub(crate) fn dispatcher_handlers_are_exhaustive(
    _analyzer: &dyn IAnalyzer,
    _file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
    semantics: &ProcedureSemantics,
    dispatcher: ProgramPointId,
) -> bool {
    let Some(statement) = exact_dispatcher_node(semantics, syntax, dispatcher) else {
        return false;
    };
    if statement.kind() != "try_statement" || statement.has_error() {
        return false;
    }
    named_children(statement)
        .into_iter()
        .filter(|child| child.kind() == "catch_clause")
        .any(|clause| php_catch_clause_catches_everything(clause, syntax.source()))
}

fn php_catch_clause_catches_everything(clause: Node<'_>, source: &str) -> bool {
    let Some(type_list) = clause.child_by_field_name("type") else {
        return false;
    };
    named_children(type_list)
        .into_iter()
        .any(|entry| php_type_names_global_throwable(entry, source))
}

fn php_type_names_global_throwable(node: Node<'_>, source: &str) -> bool {
    match node.kind() {
        "named_type" => named_children(node)
            .into_iter()
            .any(|inner| php_type_names_global_throwable(inner, source)),
        "qualified_name" => {
            let mut has_root = false;
            let mut names_namespace = false;
            let mut terminal = None;
            let mut cursor = node.walk();
            for child in node.children(&mut cursor) {
                match child.kind() {
                    "\\" => has_root = true,
                    "namespace_name" => names_namespace = true,
                    "name" => terminal = Some(child),
                    _ => {}
                }
            }
            has_root
                && !names_namespace
                && terminal.is_some_and(|name| {
                    node_text(source, name)
                        .is_some_and(|name| name.eq_ignore_ascii_case("Throwable"))
                })
        }
        _ => false,
    }
}

/// The class a `type` node names, when it names exactly one class this file
/// can be sure of.
///
/// A union, an intersection, a primitive, and a namespace-qualified name all
/// name no single in-file class, so the property they declare carries no chain
/// identity.
fn php_declared_class(source: &str, type_node: Node<'_>) -> Option<Box<str>> {
    let mut current = type_node;
    loop {
        match current.kind() {
            "type" | "optional_type" | "named_type" => {
                current = first_named_child(current)?;
            }
            // A `catch` states its caught types as a list. One entry names one
            // class; several name a choice this pass does not resolve.
            "type_list" => {
                let entries = named_children(current);
                if entries.len() != 1 {
                    return None;
                }
                current = entries[0];
            }
            _ => return php_unqualified_class_name(source, current).map(Box::<str>::from),
        }
    }
}

/// What a parameter's declared type proves its binding holds on entry.
///
/// A class names an instance of it. A bare `array` is an array; a nullable
/// `?array` may be null, which is not an object either. A scalar type admits
/// no object, because PHP converts a `Stringable` argument to the declared
/// scalar before the body runs. Unions and intersections state no single
/// answer and are left open.
fn php_parameter_local_type(source: &str, type_node: Node<'_>) -> Option<PhpLocalType> {
    let mut current = type_node;
    let mut nullable = false;
    loop {
        match current.kind() {
            "type" | "named_type" => current = first_named_child(current)?,
            "optional_type" => {
                nullable = true;
                current = first_named_child(current)?;
            }
            "primitive_type" => {
                let name = nonempty_node_text(source, current)?.to_ascii_lowercase();
                return match name.as_str() {
                    "array" if !nullable => Some(PhpLocalType::Array),
                    "array" => Some(PhpLocalType::Plain),
                    "int" | "float" | "string" | "bool" | "false" | "true" | "null" => {
                        Some(PhpLocalType::Scalar)
                    }
                    _ => None,
                };
            }
            _ => return php_declared_class(source, current).map(PhpLocalType::Class),
        }
    }
}

/// The parts a string literal interpolates, in source order. A nowdoc
/// interpolates nothing, and a heredoc's parts sit in its body.
fn php_interpolated_parts(node: Node<'_>) -> Vec<Node<'_>> {
    let body = match node.kind() {
        "encapsed_string" | "shell_command_expression" => Some(node),
        "heredoc" => node.child_by_field_name("value"),
        _ => None,
    };
    body.map(named_children)
        .unwrap_or_default()
        .into_iter()
        .filter(|part| {
            !matches!(part.kind(), "string_content" | "escape_sequence")
                && !is_comment_kind(part.kind())
        })
        .collect()
}

/// The variable at the bottom of a `$name[a][b]` element chain.
fn php_subscript_base_variable(mut node: Node<'_>) -> Option<Node<'_>> {
    while node.kind() == "subscript_expression" {
        node = *runtime_expression_children(node).first()?;
    }
    (node.kind() == "variable_name").then_some(node)
}

/// Every class-like declaration this file states, keyed by its own name.
///
/// A name two declarations share is poisoned rather than resolved: neither
/// declaration can then claim an occurrence, and the accesses fall back to the
/// procedure-local interned locator with a published field-identity gap.
fn php_class_inventory(prepared: &PreparedSyntaxTree) -> PhpClassInventory {
    let source = prepared.source();
    let mut inventory: PhpClassInventory = HashMap::default();
    let mut stack = vec![prepared.tree().root_node()];
    while let Some(node) = stack.pop() {
        stack.extend(named_children(node));
        if !matches!(
            node.kind(),
            "class_declaration" | "trait_declaration" | "enum_declaration"
        ) {
            continue;
        }
        let Some(name) = node
            .child_by_field_name("name")
            .and_then(|name| nonempty_node_text(source, name))
        else {
            continue;
        };
        let facts = php_class_facts(source, node);
        match inventory.entry(name.into()) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(facts);
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(PhpClassFacts::default());
            }
        }
    }
    php_resolve_lifetime_closure(&mut inventory);
    inventory
}

/// Settle, for every class in the file at once, whether releasing an instance
/// of it runs user code.
///
/// A class is release-closed when its own body runs nothing on release and
/// every object its properties hold is itself release-closed. That is a
/// property of the whole file, not of one declaration: `class Plain { public
/// Closing $c; }` runs `Closing::__destruct` when a `Plain` goes away, even
/// though `Plain` states no destructor of its own.
///
/// The answer is the greatest fixpoint. Every class whose own body is clean
/// and whose property types this file can follow starts closed, and a class is
/// then falsified whenever something it holds is not closed -- including a
/// class this file does not declare, which is absent from the inventory and so
/// never closed. Starting optimistic is what makes a cycle come out right:
/// `A { public B $b; }` and `B { public A $a; }` with no destructor anywhere
/// really does run nothing on release. Each pass falsifies at least one class
/// or stops, so the loop is bounded by the number of classes and needs no
/// recursion or visited set.
fn php_resolve_lifetime_closure(inventory: &mut PhpClassInventory) {
    let mut closed = inventory
        .iter()
        .map(|(name, facts)| {
            (
                name.clone(),
                facts.owns_no_release_code && !facts.holds_unfollowable,
            )
        })
        .collect::<HashMap<Box<str>, bool>>();
    loop {
        let mut falsified = Vec::new();
        for (name, facts) in inventory.iter() {
            if closed.get(name) != Some(&true) {
                continue;
            }
            if facts
                .released_classes
                .iter()
                .any(|held| closed.get(held) != Some(&true))
            {
                falsified.push(name.clone());
            }
        }
        if falsified.is_empty() {
            break;
        }
        for name in falsified {
            closed.insert(name, false);
        }
    }
    for (name, facts) in inventory.iter_mut() {
        facts.lifetime_is_closed = closed.get(name) == Some(&true);
    }
}

/// What a declared property may hold, as far as its written type states.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum PhpPropertyRelease<'tree> {
    /// Every value of this type is a scalar, so releasing it runs nothing.
    NoObject,
    /// An instance of the one class this name states, whose own release
    /// closure decides. The name is as written: the file-local rule follows
    /// only a bare name of an in-file class, and the query-time proof
    /// resolves it through the declaring file's namespace and imports.
    Class(Node<'tree>),
    /// Nobody can follow what the property holds.
    Unfollowable,
}

/// The scalar type names whose values are never objects.
///
/// The list is deliberately a whitelist. `array`, `object`, `mixed`,
/// `iterable`, `callable`, `self`, `static`, and `parent` are all spelled the
/// same way in this position and can every one of them hold an object, so
/// anything absent here is unfollowable rather than assumed harmless.
fn php_scalar_type_name(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "int" | "float" | "string" | "bool" | "true" | "false" | "null" | "void" | "never"
    )
}

/// What the `type` node of a property declaration states it may hold.
///
/// An absent type node is unfollowable, and so is a nullable object, a union,
/// and an intersection: the release rules settle a closure question and answer
/// it conservatively rather than reasoning about arms.
pub(super) fn php_property_release<'tree>(
    source: &str,
    type_node: Option<Node<'tree>>,
) -> PhpPropertyRelease<'tree> {
    let Some(mut current) = type_node else {
        return PhpPropertyRelease::Unfollowable;
    };
    loop {
        match current.kind() {
            "type" | "named_type" => {
                let Some(inner) = first_named_child(current) else {
                    return PhpPropertyRelease::Unfollowable;
                };
                current = inner;
            }
            "primitive_type" | "bottom_type" => {
                return match nonempty_node_text(source, current) {
                    Some(name) if php_scalar_type_name(name) => PhpPropertyRelease::NoObject,
                    _ => PhpPropertyRelease::Unfollowable,
                };
            }
            "name" => {
                return match nonempty_node_text(source, current) {
                    Some(name) if php_scalar_type_name(name) => PhpPropertyRelease::NoObject,
                    Some(_) => PhpPropertyRelease::Class(current),
                    None => PhpPropertyRelease::Unfollowable,
                };
            }
            "qualified_name" | "relative_name" | "fully_qualified_name" => {
                return PhpPropertyRelease::Class(current);
            }
            _ => return PhpPropertyRelease::Unfollowable,
        }
    }
}

fn php_class_facts(source: &str, node: Node<'_>) -> PhpClassFacts {
    let fully_stated = !named_children(node)
        .into_iter()
        .any(|child| matches!(child.kind(), "base_clause" | "class_interface_clause"));
    let mut facts = PhpClassFacts {
        access_is_closed: fully_stated,
        owns_no_release_code: fully_stated,
        ..PhpClassFacts::default()
    };
    let Some(body) = node.child_by_field_name("body") else {
        // A class whose body this adapter cannot read states nothing it can
        // rely on, including about what its properties hold.
        facts.holds_unfollowable = true;
        return facts;
    };
    for member in named_children(body) {
        match member.kind() {
            "use_declaration" => {
                // A used trait can state properties, magic accessors, and a
                // destructor this class body does not.
                facts.access_is_closed = false;
                facts.owns_no_release_code = false;
            }
            "property_declaration" => {
                let type_node = member.child_by_field_name("type");
                for element in named_children(member) {
                    if element.kind() != "property_element" {
                        continue;
                    }
                    let Some(name) = element.child_by_field_name("name") else {
                        continue;
                    };
                    php_record_property(source, &mut facts, name, type_node);
                }
            }
            "method_declaration" => {
                let method = member
                    .child_by_field_name("name")
                    .and_then(|name| nonempty_node_text(source, name));
                if method.is_some_and(php_property_magic_method) {
                    facts.access_is_closed = false;
                }
                if method == Some("__destruct") {
                    facts.owns_no_release_code = false;
                }
                // Constructor property promotion declares properties in the
                // parameter list rather than in the class body.
                for parameter in member
                    .child_by_field_name("parameters")
                    .map(named_children)
                    .unwrap_or_default()
                {
                    if parameter.kind() != "property_promotion_parameter" {
                        continue;
                    }
                    let Some(name) = parameter.child_by_field_name("name") else {
                        continue;
                    };
                    php_record_property(
                        source,
                        &mut facts,
                        name,
                        parameter.child_by_field_name("type"),
                    );
                }
            }
            _ => {}
        }
    }
    facts
}

fn php_record_property(
    source: &str,
    facts: &mut PhpClassFacts,
    name: Node<'_>,
    type_node: Option<Node<'_>>,
) {
    let property = php_variable_name(source, name);
    if property.is_empty() {
        return;
    }
    let anchor = source_anchor(name, 0).ok();
    match facts.properties.entry(property.into()) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(anchor);
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            entry.insert(None);
        }
    }
    if let Some(declared) = type_node.and_then(|type_node| php_declared_class(source, type_node)) {
        facts.property_classes.insert(property.into(), declared);
    }
    match php_property_release(source, type_node) {
        PhpPropertyRelease::NoObject => {}
        // This intrafile pass follows only a bare name of a class it states;
        // a namespace-qualified name is answered at query time instead.
        PhpPropertyRelease::Class(held) => match php_unqualified_class_name(source, held) {
            Some(held) => facts.released_classes.push(held.into()),
            None => facts.holds_unfollowable = true,
        },
        PhpPropertyRelease::Unfollowable => facts.holds_unfollowable = true,
    }
}

/// The memory place an expression names, when this adapter lowers it.
#[derive(Debug, Clone, Copy)]
enum PhpPlace<'tree> {
    /// `$object->name`, whose property name the source writes down.
    Field {
        object: Node<'tree>,
        name: Node<'tree>,
    },
    /// `$array[key]`, or the append form `$array[]` whose key the source does
    /// not state.
    Element {
        object: Node<'tree>,
        key: Option<Node<'tree>>,
    },
}

/// Why one assignment target is still declined, said in that target's own
/// terms rather than as one list of every shape this adapter does not lower.
fn php_declined_assignment_detail(left: Node<'_>) -> &'static str {
    match left.kind() {
        "member_access_expression" | "nullsafe_member_access_expression" => {
            "PHP assignment to a computed property name is not lowered: the name is a value, so the occurrence identifies no member"
        }
        "scoped_property_access_expression" => {
            "PHP static property assignment is not lowered: the scope expression names no resolved class here"
        }
        "list_literal" | "array_creation_expression" => {
            "PHP list and array destructuring assignment is not lowered"
        }
        "dynamic_variable_name" => {
            "PHP variable-variable assignment is not lowered: the target name is a value, not a binding this procedure states"
        }
        "function_call_expression"
        | "member_call_expression"
        | "nullsafe_member_call_expression"
        | "scoped_call_expression" => {
            "PHP assignment through a call result requires a resolved reference return"
        }
        _ => "PHP assignment to this target shape is not lowered",
    }
}

/// The value a PHP integer literal denotes.
///
/// PHP writes an integer in decimal, hexadecimal, octal -- both the legacy
/// leading-zero form and the explicit `0o` one -- or binary, and since 7.4 may
/// separate any of their digits with underscores. Two spellings of one value
/// name one array cell, so the answer is the value rather than the text. A
/// spelling this function cannot read, or one that does not fit, yields `None`
/// and the caller treats the key as non-constant.
fn php_integer_literal(text: &str) -> Option<i64> {
    let digits = text.replace('_', "");
    let (radix, body) = if let Some(rest) = digits
        .strip_prefix("0x")
        .or_else(|| digits.strip_prefix("0X"))
    {
        (16, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0b")
        .or_else(|| digits.strip_prefix("0B"))
    {
        (2, rest)
    } else if let Some(rest) = digits
        .strip_prefix("0o")
        .or_else(|| digits.strip_prefix("0O"))
    {
        (8, rest)
    } else if digits.len() > 1 && digits.starts_with('0') {
        (8, &digits[1..])
    } else {
        (10, digits.as_str())
    };
    if body.is_empty() {
        return None;
    }
    i64::from_str_radix(body, radix).ok()
}

/// The integer a PHP array key string is cast to, when PHP casts it.
///
/// PHP casts a string key to an integer only when the string is the canonical
/// decimal representation of one: an optional `-`, then digits with no leading
/// zero unless the whole number is `0`, no `+`, no whitespace, and a value
/// that fits. So `"0"` and `0` are one cell while `"007"`, `"-0"`, `" 7"`, and
/// `"1_000"` all stay strings -- the underscore separator is a source-literal
/// spelling, not part of a string's value.
fn php_integer_string_key(text: &str) -> Option<i64> {
    let (negative, digits) = match text.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, text),
    };
    if digits.is_empty() || !digits.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    if digits.len() > 1 && digits.starts_with('0') {
        return None;
    }
    if negative && digits == "0" {
        return None;
    }
    let value = digits.parse::<i64>().ok()?;
    Some(if negative { -value } else { value })
}

/// The cell an element key names, when the key is a constant.
///
/// PHP normalizes every array key to an integer or a string, and the source
/// spelling is not part of it: `$a['k']` and `$a["k"]` are one cell, and so
/// are `$a["0"]` and `$a[0]`. The answer is therefore the normalized key
/// rather than the text, so a store and a load written differently still meet.
///
/// A string that interpolates, or that carries an escape this adapter does not
/// decode, names no proven cell. Neither does a float: PHP truncates it toward
/// zero, and rather than reimplement that cast the key is declined and the
/// caller publishes its scoped index-memory gap. `true`, `false`, and `null`
/// are cast exactly, to `1`, `0`, and the empty string.
fn php_constant_key(source: &str, node: Node<'_>) -> Option<Box<str>> {
    match node.kind() {
        "integer" => {
            let value = php_integer_literal(nonempty_node_text(source, node)?)?;
            Some(format!("i:{value}").into())
        }
        "boolean" => {
            let text = nonempty_node_text(source, node)?;
            if text.eq_ignore_ascii_case("true") {
                Some("i:1".into())
            } else if text.eq_ignore_ascii_case("false") {
                Some("i:0".into())
            } else {
                None
            }
        }
        "null" => Some("s:".into()),
        // Only the unbraced interpolation form treats a bare index name as
        // a string. Within braces it is an ordinary constant expression.
        "name"
            if node.parent().is_some_and(|subscript| {
                subscript.kind() == "subscript_expression"
                    && matches!(named_children_without_comments(subscript).as_slice(), [_, index] if *index == node)
                    && subscript.parent().is_some_and(|owner| matches!(owner.kind(), "encapsed_string" | "heredoc_body" | "shell_command_expression"))
                    && !subscript.prev_sibling().is_some_and(|sibling| sibling.kind() == "{")
            }) =>
        {
            let content = nonempty_node_text(source, node)?;
            Some(match php_integer_string_key(content) {
                Some(value) => format!("i:{value}").into(),
                None => format!("s:{content}").into(),
            })
        }
        "string" | "encapsed_string" => {
            let mut content = None;
            for child in named_children(node) {
                match child.kind() {
                    "string_content" if content.is_none() => {
                        content = Some(node_text(source, child)?);
                    }
                    _ => return None,
                }
            }
            let content = content.unwrap_or_default();
            Some(match php_integer_string_key(content) {
                Some(value) => format!("i:{value}").into(),
                None => format!("s:{content}").into(),
            })
        }
        _ => None,
    }
}

/// The integer a canonical key from [`php_constant_key`] names, or `None` for
/// a string key. The input is that function's own `i:`/`s:` encoding, not
/// source text.
fn php_canonical_integer_key(key: &str) -> Option<i64> {
    let integer = key.strip_prefix("i:")?;
    let value = integer.parse().ok();
    debug_assert!(value.is_some(), "canonical PHP integer key {key:?}");
    value
}

fn php_place_detail(place: &PhpPlace<'_>) -> &'static str {
    match place {
        PhpPlace::Field { .. } => "property access and magic property dispatch",
        PhpPlace::Element { .. } => "array access and ArrayAccess protocol dispatch",
    }
}

/// The place an expression names, when the shape is one this adapter lowers.
///
/// A property whose name is computed -- `$o->$name`, `$o->{expr}` -- names no
/// place here: the name is a value, so the occurrence identifies no member,
/// and lowering it as an any-member access would let one write meet an
/// unrelated read. A static property, a destructuring pattern, and a
/// variable-variable are declined for their own reasons at the call site.
fn php_place(node: Node<'_>) -> Option<PhpPlace<'_>> {
    match node.kind() {
        "member_access_expression" | "nullsafe_member_access_expression" => {
            let object = node.child_by_field_name("object")?;
            let name = node.child_by_field_name("name")?;
            (name.kind() == "name").then_some(PhpPlace::Field { object, name })
        }
        "subscript_expression" => {
            let children = runtime_expression_children(node);
            let object = *children.first()?;
            Some(PhpPlace::Element {
                object,
                key: children.get(1).copied(),
            })
        }
        _ => None,
    }
}

/// The names a `foreach` clause binds, and whether it also binds a shape this
/// adapter does not lower.
///
/// The clause's first child is the collection, which is read; everything after
/// it is a target. `as $value` binds one name, `as $key => $value` binds the
/// two sides of a `pair`. A by-reference target writes back into the
/// collection, and a destructuring target spreads one element across several
/// names; neither is lowered, and the caller declines for them.
fn php_foreach_targets(node: Node<'_>) -> (Vec<Node<'_>>, bool) {
    let body = node.child_by_field_name("body");
    let mut pending = named_children(node)
        .into_iter()
        .filter(|child| body.is_none_or(|body| child.id() != body.id()))
        .collect::<Vec<_>>();
    if pending.is_empty() {
        return (Vec::new(), false);
    }
    pending.remove(0);
    let mut targets = Vec::new();
    let mut unlowered = false;
    while let Some(target) = pending.pop() {
        match target.kind() {
            "variable_name" => targets.push(target),
            "pair" => pending.extend(named_children(target)),
            _ => unlowered = true,
        }
    }
    (targets, unlowered)
}

/// Whether this expression is written by the assignment that contains it.
///
/// A write target is not a read. A lowered store replaces its evaluation list
/// so the target is never scheduled, but a declined one -- a destructuring
/// pattern, a target this adapter does not lower -- still schedules its own
/// operands. Minting a `MemoryLoad` there would publish a read of the very
/// location the statement overwrites.
fn is_php_assignment_target(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "parenthesized_expression"
            | "list_literal"
            | "array_creation_expression"
            | "array_element_initializer" => current = parent,
            "assignment_expression" | "reference_assignment_expression" => {
                return field_matches(parent, "left", current);
            }
            _ => return false,
        }
    }
    false
}

/// What one local name of a procedure holds, when every binding of it agrees.
#[derive(Debug, Clone, PartialEq, Eq)]
enum PhpLocalType {
    /// An instance of exactly this class.
    Class(Box<str>),
    /// A PHP array. An array is not an object, so no `ArrayAccess` dispatch or
    /// magic accessor can run behind an element access on it.
    Array,
    /// A value that is not an object: a scalar, or a value read out of a
    /// request superglobal, which the SAPI fills with strings and arrays of
    /// them. Converting it to a string runs no `__toString`, but an element
    /// read on it may still be a string offset, so it is not an `Array`.
    Plain,
    /// A scalar value, excluding arrays and objects.
    Scalar,
}

impl PhpLocalType {
    /// Whether string conversion of this value runs no user code. An array
    /// converts to `"Array"` with a warning, like the missing-element read the
    /// adapter already treats as a warning rather than an abort.
    fn converts_to_string_without_user_code(&self) -> bool {
        matches!(self, Self::Array | Self::Plain | Self::Scalar)
    }
}

/// The superglobals PHP itself fills before any user code runs, each an array
/// of strings and nested arrays. `$GLOBALS` and `$_SESSION` are absent: the
/// first aliases the global symbol table, and the second holds whatever the
/// program stored. A procedure that rebinds or writes into one loses the fact
/// (`php_local_types`); a write from another procedure is outside what this
/// file-local pass can see, and PHP code does not replace request input
/// wholesale with objects.
const PHP_REQUEST_SUPERGLOBALS: [&str; 7] = [
    "_GET", "_POST", "_COOKIE", "_REQUEST", "_FILES", "_SERVER", "_ENV",
];

/// The class name of the type-like declaration this callable is written in.
fn enclosing_class_name(source: &str, node: Node<'_>) -> Option<Box<str>> {
    let candidate = brokk_bifrost_core::analyzer::structural::adapter_helpers::nearest_ancestor(
        node,
        |kind| {
            matches!(
                kind,
                "class_declaration" | "trait_declaration" | "enum_declaration"
            )
        },
    )?;
    declaration_container_name(source, candidate)
}

/// What each local name of one procedure holds.
///
/// The pass is a single source-order sweep, which is enough for the shape it
/// serves: a name is bound before it is read, and `$alias = $original` carries
/// the class the earlier binding proved. A name two bindings disagree about is
/// removed rather than guessed, so an access through it falls back to the
/// interned locator and publishes its own field-identity gap.
fn php_local_types(
    prepared: &PreparedSyntaxTree,
    inventory: &PhpClassInventory,
    callable: Node<'_>,
    body: Node<'_>,
    enclosing_class: Option<&str>,
) -> HashMap<Box<str>, PhpLocalType> {
    let source = prepared.source();
    let mut types: HashMap<Box<str>, PhpLocalType> = HashMap::default();
    let mut conflicting: Vec<Box<str>> = Vec::new();
    let mut dependencies: Vec<(Box<str>, Box<str>, PhpLocalType)> = Vec::new();

    let mut parameter_names = Vec::new();
    for parameter in callable
        .child_by_field_name("parameters")
        .map(named_children)
        .unwrap_or_default()
    {
        if !matches!(
            parameter.kind(),
            "simple_parameter" | "property_promotion_parameter" | "variadic_parameter"
        ) {
            continue;
        }
        let Some(mut name_node) = parameter.child_by_field_name("name") else {
            continue;
        };
        let by_reference =
            name_node.kind() == "by_ref" || has_direct_named_child(parameter, "reference_modifier");
        if name_node.kind() == "by_ref" {
            let Some(inner) = first_named_child(name_node) else {
                continue;
            };
            name_node = inner;
        }
        let name = php_variable_name(source, name_node);
        if name.is_empty() {
            continue;
        }
        parameter_names.push(Box::<str>::from(name));
        let declared = (!by_reference && parameter.kind() != "variadic_parameter")
            .then(|| {
                parameter
                    .child_by_field_name("type")
                    .and_then(|type_node| php_parameter_local_type(source, type_node))
            })
            .flatten();
        if let Some(declared) = declared {
            types.insert(name.into(), declared);
        } else {
            conflicting.push(name.into());
        }
    }
    if callable.kind() == "anonymous_function"
        && let Some(use_clause) = named_children(callable)
            .into_iter()
            .find(|child| child.kind() == "anonymous_function_use_clause")
    {
        php_conflict_binding_variables(source, use_clause, &mut conflicting);
    }
    for name in PHP_REQUEST_SUPERGLOBALS {
        types.insert(name.into(), PhpLocalType::Array);
    }

    let bind = |types: &mut HashMap<Box<str>, PhpLocalType>,
                conflicting: &mut Vec<Box<str>>,
                name: &str,
                inferred: Option<PhpLocalType>| {
        if name.is_empty() || name == "this" {
            return;
        }
        match inferred {
            Some(inferred) if types.get(name) == Some(&inferred) => {}
            Some(PhpLocalType::Scalar | PhpLocalType::Plain)
                if matches!(
                    types.get(name),
                    Some(PhpLocalType::Scalar | PhpLocalType::Plain)
                ) =>
            {
                types.insert(name.into(), PhpLocalType::Plain);
            }
            Some(inferred) if !types.contains_key(name) => {
                types.insert(name.into(), inferred);
            }
            _ => {
                types.remove(name);
                conflicting.push(name.into());
            }
        }
    };

    let mut stack = vec![body];
    let mut ordered = Vec::new();
    let mut unknown_symbol_table = false;
    while let Some(node) = stack.pop() {
        if is_nested_php_declaration_boundary(node) {
            // A nested closure can mutate the outer variable through a use-by-reference capture.
            if node.kind() == "anonymous_function"
                && let Some(use_clause) = named_children(node)
                    .into_iter()
                    .find(|child| child.kind() == "anonymous_function_use_clause")
            {
                for capture in named_children(use_clause) {
                    if capture.kind() == "by_ref" {
                        php_conflict_binding_variables(source, capture, &mut conflicting);
                    }
                }
            }
            continue;
        }
        if node.kind() == "dynamic_variable_name" || php_symbol_table_function(source, node) {
            unknown_symbol_table = true;
        }
        if callable.kind() == "arrow_function" && node.kind() == "variable_name" {
            let name = php_variable_name(source, node);
            if !name.is_empty()
                && name != "this"
                && !PHP_REQUEST_SUPERGLOBALS.contains(&name)
                && !parameter_names
                    .iter()
                    .any(|parameter| parameter.as_ref() == name)
            {
                conflicting.push(name.into());
            }
        }
        ordered.push(node);
        stack.extend(named_children(node));
    }
    if unknown_symbol_table && !is_callable_kind(callable.kind()) {
        return HashMap::default();
    }
    ordered.sort_by_key(|node| (node.start_byte(), node.end_byte()));
    for node in ordered {
        match node.kind() {
            "reference_assignment_expression" => {
                // Both names can be rebound through the resulting alias.
                php_conflict_binding_variables(source, node, &mut conflicting);
            }
            "assignment_expression" => {
                let (Some(left), Some(right)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("right"),
                ) else {
                    continue;
                };
                if left.kind() == "subscript_expression" {
                    // An element write may store an object into a request
                    // superglobal, so its elements are no longer plain.
                    if let Some(base) = php_subscript_base_variable(left) {
                        let name = php_variable_name(source, base);
                        if PHP_REQUEST_SUPERGLOBALS.contains(&name) {
                            types.remove(name);
                            conflicting.push(name.into());
                        }
                    }
                    continue;
                }
                if left.kind() != "variable_name" {
                    if matches!(left.kind(), "list_literal" | "array_creation_expression") {
                        php_conflict_binding_variables(source, left, &mut conflicting);
                    }
                    continue;
                }
                let name = php_variable_name(source, left);
                if PHP_REQUEST_SUPERGLOBALS.contains(&name) {
                    // A replacement array may contain arbitrary objects.
                    types.remove(name);
                    conflicting.push(name.into());
                    continue;
                }
                let inferred =
                    php_expression_local_type(source, inventory, &types, enclosing_class, right, 0);
                if inferred.is_some() {
                    record_php_local_type_dependency(
                        &mut dependencies,
                        &types,
                        source,
                        php_variable_name(source, left),
                        right,
                    );
                }
                bind(
                    &mut types,
                    &mut conflicting,
                    php_variable_name(source, left),
                    inferred,
                );
            }
            "augmented_assignment_expression" => {
                let (Some(left), Some(operator)) = (
                    node.child_by_field_name("left"),
                    node.child_by_field_name("operator"),
                ) else {
                    continue;
                };
                if left.kind() != "variable_name" {
                    continue;
                }
                let name = php_variable_name(source, left);
                if operator.kind() == ".=" {
                    bind(
                        &mut types,
                        &mut conflicting,
                        name,
                        Some(PhpLocalType::Scalar),
                    );
                } else if operator.kind() == "??=" {
                    // The result is either the old value or the right operand.
                    let inferred = node.child_by_field_name("right").and_then(|right| {
                        php_expression_local_type(
                            source,
                            inventory,
                            &types,
                            enclosing_class,
                            right,
                            0,
                        )
                    });
                    if types.contains_key(name) {
                        if inferred.is_some()
                            && let Some(right) = node.child_by_field_name("right")
                        {
                            record_php_local_type_dependency(
                                &mut dependencies,
                                &types,
                                source,
                                name,
                                right,
                            );
                        }
                        bind(&mut types, &mut conflicting, name, inferred);
                    } else {
                        conflicting.push(name.into());
                    }
                } else {
                    let right = node.child_by_field_name("right");
                    let rhs_type = right.and_then(|right| {
                        php_expression_local_type(
                            source,
                            inventory,
                            &types,
                            enclosing_class,
                            right,
                            0,
                        )
                    });
                    // Scalar arithmetic stays scalar, and array union of two
                    // arrays stays an array. Any other operand pair can reach
                    // an extension operator handler that returns an object.
                    let keeps_type = match (types.get(name), &rhs_type) {
                        (Some(PhpLocalType::Scalar), Some(PhpLocalType::Scalar)) => true,
                        (Some(PhpLocalType::Array), Some(PhpLocalType::Array)) => {
                            operator.kind() == "+="
                        }
                        _ => false,
                    };
                    if keeps_type {
                        record_php_local_type_dependency(
                            &mut dependencies,
                            &types,
                            source,
                            name,
                            right.expect("typed RHS exists"),
                        );
                    } else if rhs_type != Some(PhpLocalType::Scalar) {
                        types.remove(name);
                        conflicting.push(name.into());
                    }
                }
            }
            "catch_clause" => {
                if let Some(name) = node.child_by_field_name("name") {
                    let inferred = node
                        .child_by_field_name("type")
                        .and_then(|type_node| php_declared_class(source, type_node))
                        .map(PhpLocalType::Class);
                    bind(
                        &mut types,
                        &mut conflicting,
                        php_variable_name(source, name),
                        inferred,
                    );
                }
            }
            "foreach_statement" => {
                // The first non-body child is the collection; the rest are targets.
                let body = node.child_by_field_name("body");
                let children = named_children(node)
                    .into_iter()
                    .filter(|child| body.is_none_or(|body| child.id() != body.id()))
                    .collect::<Vec<_>>();
                let mut has_reference = false;
                for target in children.iter().skip(1) {
                    php_conflict_binding_variables(source, *target, &mut conflicting);
                    let mut pending = vec![*target];
                    while let Some(part) = pending.pop() {
                        has_reference |= part.kind() == "by_ref";
                        pending.extend(named_children(part));
                    }
                }
                // An element alias can modify the iterated array, including
                // the strings-and-arrays invariant of a request superglobal.
                if has_reference && let Some(collection) = children.first() {
                    php_conflict_binding_variables(source, *collection, &mut conflicting);
                }
            }
            "global_declaration" | "static_variable_declaration" | "unset_statement" | "by_ref" => {
                php_conflict_binding_variables(source, node, &mut conflicting);
            }
            _ => {}
        }
    }
    for name in conflicting {
        types.remove(&name);
    }
    if unknown_symbol_table {
        // Function-local dynamic lookup and extract/compact cannot name
        // superglobals; preserve only their still-valid global facts.
        types.retain(|name, _| PHP_REQUEST_SUPERGLOBALS.contains(&name.as_ref()));
    }
    // A source may conflict later in a loop, or weaken from Scalar to Plain.
    // Once a dependent is removed, all facts derived from it are invalid too.
    let mut dependents: HashMap<Box<str>, Vec<Box<str>>> = HashMap::default();
    let mut pending = Vec::new();
    for (target, dependency, observed) in dependencies {
        if types.get(&dependency) != Some(&observed) {
            pending.push(target.clone());
        }
        dependents.entry(dependency).or_default().push(target);
    }
    while let Some(target) = pending.pop() {
        if types.remove(&target).is_some()
            && let Some(next) = dependents.get(&target)
        {
            pending.extend(next.iter().cloned());
        }
    }
    types
}

/// Conservatively invalidate local names mentioned in a binding target.
fn php_conflict_binding_variables(source: &str, node: Node<'_>, conflicting: &mut Vec<Box<str>>) {
    let mut pending = vec![node];
    while let Some(current) = pending.pop() {
        if current.kind() == "variable_name" {
            let name = php_variable_name(source, current);
            if !name.is_empty() && name != "this" {
                conflicting.push(name.into());
            }
        } else {
            pending.extend(named_children(current));
        }
    }
}

/// Record the local fact that php_expression_local_type reads, if any.
fn record_php_local_type_dependency(
    dependencies: &mut Vec<(Box<str>, Box<str>, PhpLocalType)>,
    types: &HashMap<Box<str>, PhpLocalType>,
    source: &str,
    target: &str,
    mut node: Node<'_>,
) {
    loop {
        node = match node.kind() {
            "variable_name" => {
                let name = php_variable_name(source, node);
                if let Some(local_type) = types.get(name) {
                    dependencies.push((target.into(), name.into(), local_type.clone()));
                }
                return;
            }
            "subscript_expression" => match php_subscript_base_variable(node) {
                Some(base) => base,
                None => return,
            },
            "parenthesized_expression" | "error_suppression_expression" => {
                match first_runtime_named_child(node) {
                    Some(inner) => inner,
                    None => return,
                }
            }
            "clone_expression" => match clone_object_operand(node, source) {
                Some(inner) => inner,
                None => return,
            },
            "member_access_expression" | "nullsafe_member_access_expression" => {
                match node.child_by_field_name("object") {
                    Some(object) => object,
                    None => return,
                }
            }
            _ => return,
        };
    }
}

/// The local type an expression produces, when its syntax states one.
fn php_expression_local_type(
    source: &str,
    inventory: &PhpClassInventory,
    types: &HashMap<Box<str>, PhpLocalType>,
    enclosing_class: Option<&str>,
    node: Node<'_>,
    depth: usize,
) -> Option<PhpLocalType> {
    // A property chain is finite in practice; the bound keeps a pathological
    // source from walking one occurrence per nesting level.
    if depth > 16 {
        return None;
    }
    match node.kind() {
        "array_creation_expression" => Some(PhpLocalType::Array),
        "string" | "encapsed_string" | "heredoc" | "nowdoc" | "integer" | "float" | "boolean"
        | "null" => Some(PhpLocalType::Scalar),
        "binary_expression"
            if node
                .child_by_field_name("operator")
                .is_some_and(|operator| operator.kind() == ".") =>
        {
            Some(PhpLocalType::Scalar)
        }
        // An element of request input is a string or a nested array, as long
        // as this procedure left the superglobal itself alone.
        "subscript_expression" => {
            let base = php_subscript_base_variable(node)?;
            let name = php_variable_name(source, base);
            (PHP_REQUEST_SUPERGLOBALS.contains(&name)
                && types.get(name) == Some(&PhpLocalType::Array))
            .then_some(PhpLocalType::Plain)
        }
        "object_creation_expression" => named_children(node)
            .into_iter()
            .find(|child| {
                matches!(
                    child.kind(),
                    "name" | "qualified_name" | "anonymous_class" | "variable_name"
                )
            })
            .and_then(|child| php_unqualified_class_name(source, child))
            .map(|name| PhpLocalType::Class(name.into())),
        "parenthesized_expression" | "error_suppression_expression" | "clone_expression" => {
            let inner = if node.kind() == "clone_expression" {
                clone_object_operand(node, source)
            } else {
                first_runtime_named_child(node)
            }?;
            php_expression_local_type(source, inventory, types, enclosing_class, inner, depth + 1)
        }
        "variable_name" => {
            let name = php_variable_name(source, node);
            if name == "this" {
                return enclosing_class.map(|class| PhpLocalType::Class(class.into()));
            }
            types.get(name).cloned()
        }
        "member_access_expression" | "nullsafe_member_access_expression" => {
            let object = node.child_by_field_name("object")?;
            let name = node.child_by_field_name("name")?;
            if name.kind() != "name" {
                return None;
            }
            let property = nonempty_node_text(source, name)?;
            let PhpLocalType::Class(class) = php_expression_local_type(
                source,
                inventory,
                types,
                enclosing_class,
                object,
                depth + 1,
            )?
            else {
                return None;
            };
            inventory
                .get(&class)?
                .property_classes
                .get(property)
                .cloned()
                .map(PhpLocalType::Class)
        }
        _ => None,
    }
}

fn php_magic_constant_expression(source: &str, node: Node<'_>) -> bool {
    if node.kind() != "name"
        || !node_text(source, node)
            .is_some_and(|name| brokk_bifrost_php::php_magic_constant(name).is_some())
    {
        return false;
    }
    let Some(parent) = node.parent() else {
        return false;
    };
    let kind = parent.kind();
    if matches!(
        kind,
        "qualified_name"
            | "relative_name"
            | "namespace_name"
            | "named_type"
            | "const_element"
            | "goto_statement"
            | "named_label_statement"
    ) {
        return false;
    }
    let is_field = |field| {
        parent
            .child_by_field_name(field)
            .is_some_and(|child| child.id() == node.id())
    };
    if ((kind.starts_with("member_")
        || kind.starts_with("scoped_")
        || kind == "class_constant_access_expression")
        && (is_field("name") || is_field("scope")))
        || (kind == "named_argument" && is_field("name"))
        || (kind == "function_call_expression" && is_field("function"))
        || ((kind.ends_with("_declaration") || kind.ends_with("_definition")) && is_field("name"))
        || kind == "class_constant_access_expression"
    {
        return false;
    }
    true
}

fn expression_value_kind(source: &str, node: Node<'_>) -> SemanticValueKind {
    if php_magic_constant_expression(source, node) {
        return SemanticValueKind::Constant;
    }
    if let Some(kind) = php_scalar_literal_value_kind(source, node) {
        return kind;
    }
    if php_operator_result_is_data_free(source, node) || node.kind() == "print_intrinsic" {
        return SemanticValueKind::LanguageDefined("php.data_free_operator_result".into());
    }
    if is_first_class_callable(node) {
        return SemanticValueKind::Callable;
    }
    // `Foo::class` on a static scope is the compile-time class-name string;
    // a dynamic `$object::class` is left to the access lowering.
    if node.kind() == "class_constant_access_expression"
        && let [scope, member] = named_children_without_comments(node).as_slice()
        && matches!(
            scope.kind(),
            "name" | "qualified_name" | "relative_name" | "relative_scope"
        )
        && member.kind() == "name"
        && node_text(source, *member).is_some_and(|name| name.eq_ignore_ascii_case("class"))
    {
        return SemanticValueKind::Constant;
    }
    match node.kind() {
        "anonymous_function" | "arrow_function" => SemanticValueKind::Callable,
        "integer" | "float" | "boolean" | "null" | "string" | "string_content" => {
            SemanticValueKind::Constant
        }
        _ => SemanticValueKind::Temporary,
    }
}

/// The PHP bindings whose scalar representation is established by exact
/// syntax. A local enters this list only when its literal initializers agree;
/// later non-literal writes are stored as unknown by the scalar solver. A
/// successful `int` or `bool` parameter call has already performed weak-mode
/// coercion before the body executes, so `strict_types` does not change this
/// entry fact. By-reference, variadic, promoted-property, nullable, union and
/// unresolved parameters remain open.
pub fn php_declared_scalar_types(
    procedure: &ProcedureHandle,
    prepared: &PreparedSyntaxTree,
) -> Vec<(ValueId, DeclaredScalarType)> {
    let bindings = binding_nodes(procedure, prepared);
    let Some((_, _, first_binding)) = bindings.first().copied() else {
        return Vec::new();
    };
    let mut callable = first_binding;
    while let Some(parent) = callable.parent() {
        callable = parent;
        if is_callable_kind(callable.kind()) {
            break;
        }
    }
    let source = prepared.source();
    let mut literal_types = HashMap::<Box<str>, Option<DeclaredScalarType>>::default();
    let mut stack = vec![callable];
    while let Some(node) = stack.pop() {
        if node.id() != callable.id() && is_nested_php_declaration_boundary(node) {
            continue;
        }
        if node.kind() == "assignment_expression"
            && let (Some(left), Some(right)) = (
                node.child_by_field_name("left"),
                node.child_by_field_name("right"),
            )
            && left.kind() == "variable_name"
        {
            let name = php_variable_name(source, left);
            if let Some(kind) = php_scalar_literal_declared_type(source, right) {
                match literal_types.get(name).copied() {
                    None => {
                        literal_types.insert(name.into(), Some(kind));
                    }
                    Some(Some(previous)) if previous == kind => {}
                    Some(_) => {
                        literal_types.insert(name.into(), None);
                    }
                }
            }
        }
        stack.extend(named_children(node));
    }

    bindings
        .into_iter()
        .filter_map(|(value, parameter, name)| {
            if parameter {
                // A formal parameter maps to its whole declaration; accept
                // its variable name as well.
                let declaration = if name.kind() == "variable_name" {
                    name.parent()?
                } else {
                    name
                };
                // A default that may be `null`, including a constant
                // expression, makes a scalar type implicitly nullable, so only
                // an integer or Boolean literal default keeps the seed.
                if declaration.kind() != "simple_parameter"
                    || has_direct_named_child(declaration, "reference_modifier")
                    || has_direct_named_child(declaration, "by_ref")
                    || declaration
                        .child_by_field_name("default_value")
                        .is_some_and(|default| {
                            php_scalar_literal_declared_type(source, default).is_none()
                        })
                {
                    return None;
                }
                let scalar_type = declaration
                    .child_by_field_name("type")
                    .and_then(|type_node| php_scalar_declared_type(source, type_node))?;
                return Some((value, scalar_type));
            }
            let name = php_variable_name(source, name);
            literal_types
                .get(name)
                .copied()
                .flatten()
                .map(|scalar_type| (value, scalar_type))
        })
        .collect()
}

fn php_scalar_literal_declared_type(source: &str, node: Node<'_>) -> Option<DeclaredScalarType> {
    match php_scalar_literal_value_kind(source, node)? {
        SemanticValueKind::SignedInteger(_) => Some(DeclaredScalarType::Signed(64)),
        SemanticValueKind::Boolean(_) => Some(DeclaredScalarType::Boolean),
        SemanticValueKind::UnsignedInteger(_) => Some(DeclaredScalarType::Signed(64)),
        _ => None,
    }
}

fn php_scalar_declared_type(source: &str, mut type_node: Node<'_>) -> Option<DeclaredScalarType> {
    loop {
        match type_node.kind() {
            "type" | "named_type" => type_node = first_named_child(type_node)?,
            "primitive_type" | "name" => {
                return match nonempty_node_text(source, type_node)?
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "int" => Some(DeclaredScalarType::Signed(64)),
                    "bool" => Some(DeclaredScalarType::Boolean),
                    _ => None,
                };
            }
            _ => return None,
        }
    }
}

fn is_runtime_leaf(kind: &str) -> bool {
    matches!(
        kind,
        "name"
            | "qualified_name"
            | "namespace_name"
            | "variable_name"
            | "integer"
            | "float"
            | "boolean"
            | "null"
            | "string"
            | "string_content"
            | "escape_sequence"
            | "variadic_placeholder"
            | "comment"
    )
}

#[cfg(test)]
mod tests {
    use brokk_bifrost_test_macros::hardwon;
    use std::sync::Arc;

    use crate::analyzer::php::semantic::*;

    use brokk_bifrost_core::analyzer::model::LanguageDialect;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSourceOrigin;

    use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxSource;

    use brokk_bifrost_core::text_utils::compute_line_starts;

    /// Lower one inline PHP file and return the procedures the adapter built.
    ///
    /// A lowering failure is not a partial result: the provider drops the whole
    /// file's semantics, so every query over any procedure in it disappears.
    /// That is what makes the shape of this harness the point -- an `expect`
    /// here stands for a file that a campaign would find silently unqueryable.
    fn prepare_php(source: &str) -> PreparedSyntaxTree {
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP grammar must load");
        let tree = parser.parse(source, None).expect("PHP source must parse");
        PreparedSyntaxTree::new(
            PreparedSyntaxSource::Exact(Arc::<str>::from(source)),
            tree,
            compute_line_starts(source),
            LanguageDialect::Standard(Language::Php),
            PreparedSourceOrigin::Disk,
        )
    }

    fn lower_php_outcome(
        source: &str,
        budget: &SemanticBudget,
        cancellation: &CancellationToken,
    ) -> SemanticOutcome<Vec<ProcedureSemanticsParts>> {
        let prepared = prepare_php(source);
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.php");
        PhpSemanticLowerer
            .lower(
                &file,
                &prepared,
                budget,
                cancellation,
                &brokk_bifrost_core::retention_budget::RetentionBudget::new(64 * 1024 * 1024),
            )
            .expect("PHP lowering must not fail")
    }

    fn lower_php(source: &str) -> Vec<ProcedureSemanticsParts> {
        let outcome = lower_php_outcome(
            source,
            &SemanticBudget::default(),
            &CancellationToken::default(),
        );
        match outcome {
            SemanticOutcome::Complete { value, .. } => value,
            other => panic!("the fixture is small enough to lower completely: {other:#?}"),
        }
    }

    #[test]
    #[hardwon("#21540: PHP recovery skipped budget and cancellation checks on clean siblings")]
    fn php_recovery_scan_charges_clean_siblings() {
        let mut source = String::from("<?php ");
        for index in 0..32 {
            source.push_str(&format!("function f{index}() {{}} "));
        }
        source.push_str("sink(");
        let prepared = prepare_php(&source);
        assert!(prepared.tree().root_node().has_error());
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.php");
        let mut limits = SemanticBudget::default().limits();
        limits.nested_entries = 8;
        let budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let outcome =
            enumerate_procedures(&file, &prepared, &budget, &CancellationToken::default())
                .expect("inventory returns a typed budget outcome");
        assert!(matches!(
            outcome,
            ProcedureInventoryOutcome::ExceededBudget { ref exceeded, .. }
                if exceeded.dimension() == SemanticBudgetDimension::NestedEntries
        ));

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let outcome =
            enumerate_procedures(&file, &prepared, &SemanticBudget::default(), &cancellation)
                .expect("inventory returns a typed cancellation outcome");
        assert!(matches!(
            outcome,
            ProcedureInventoryOutcome::Cancelled { .. }
        ));
    }

    #[test]
    #[hardwon("#21540: PHP file statement scans outlived semantic budget and cancellation stops")]
    fn php_file_statement_scan_stops_on_budget_and_cancellation() {
        let declarations =
            prepare_php("<?php function f() {} class C {} interface I {} trait T {} enum E {}");
        let file = ProjectFile::new(std::env::temp_dir(), "fixture.php");
        let mut limits = SemanticBudget::default().limits();
        limits.nested_entries = 1;
        let budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let outcome =
            enumerate_procedures(&file, &declarations, &budget, &CancellationToken::default())
                .expect("inventory returns a typed budget outcome");
        assert!(matches!(
            outcome,
            ProcedureInventoryOutcome::ExceededBudget { ref exceeded, .. }
                if exceeded.dimension() == SemanticBudgetDimension::NestedEntries
        ));

        let cancellation = CancellationToken::new();
        cancellation.cancel();
        let outcome = enumerate_procedures(
            &file,
            &declarations,
            &SemanticBudget::default(),
            &cancellation,
        )
        .expect("inventory returns a typed cancellation outcome");
        assert!(matches!(
            outcome,
            ProcedureInventoryOutcome::Cancelled { .. }
        ));

        let mut statements = String::from("<?php ");
        for index in 0..32 {
            statements.push_str(&format!("sink({index});"));
        }
        let mut limits = SemanticBudget::default().limits();
        limits.program_points = 8;
        let budget = SemanticBudget::new(limits).expect("positive semantic limits");
        let outcome = lower_php_outcome(&statements, &budget, &CancellationToken::default());
        assert!(matches!(
            outcome,
            SemanticOutcome::ExceededBudget { ref exceeded, .. }
                if exceeded.dimension() == SemanticBudgetDimension::ProgramPoints
        ));

        let prepared = prepare_php(&statements);
        let cancellation = CancellationToken::default();
        let outcome =
            enumerate_procedures(&file, &prepared, &SemanticBudget::default(), &cancellation)
                .expect("unconstrained inventory succeeds");
        let ProcedureInventoryOutcome::Complete { value: specs, .. } = outcome else {
            panic!("unconstrained file inventory must complete");
        };
        let spec = specs
            .into_iter()
            .find(|spec| spec.kind == ProcedureKind::Initializer)
            .expect("file initializer");
        let parts = ProcedureSemanticsParts::new(
            spec.id,
            spec.locator,
            spec.kind,
            SourceMappingId::new(0),
            EvidenceId::new(0),
            spec.properties,
        );
        let mut start =
            ProcedureLoweringSession::start(parts, &SemanticBudget::default(), &cancellation)
                .expect("lowering session starts before cancellation");
        let mut visited = 0;
        let outcome = visit_php_top_level_executable_statements(
            prepared.tree().root_node(),
            || {
                brokk_bifrost_semantic::analyzer::semantic::lowering::charge_lowering_traversal_step(
                    &mut start.builder,
                    &cancellation,
                )
            },
            |_| {
                visited += 1;
                cancellation.cancel();
                Ok(true)
            },
        );
        assert!(matches!(outcome, Err(ProcedureLoweringError::Cancelled(_))));
        assert_eq!(visited, 1);
    }

    #[test]
    #[hardwon("#21540: executable PHP file statements lacked a procedure")]
    fn php_file_initializer_inventory_and_ownership() {
        for source in [
            "<?php declare(strict_types=1); function f() {} class C {}",
            "<?php namespace A\\B { function f() {} class C {} } namespace { function g() {} }",
        ] {
            assert!(
                lower_php(source)
                    .iter()
                    .all(|p| p.kind != ProcedureKind::Initializer),
                "{source}"
            );
        }
        for source in [
            "<?php declare(strict_types=1); sink($_GET['u']);",
            "<?php namespace A\\B { sink($_GET['u']); } namespace { sink($_GET['v']); }",
            "<?php namespace A; sink($_GET['u']); namespace B; sink($_GET['v']);",
            "html <?= sink($_GET['u']) ?><?php sink($_GET['v']); ?>",
            "<?php class Box { public function __construct($v) {} } const X = new Box(1);",
            "<?php class Box { public function __construct($v) {} } const X = new Box(1) /* note */;",
        ] {
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .expect(source);
            assert!(!file.call_sites.is_empty(), "{source}");
            assert!(
                !file
                    .gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::ParameterFlow),
                "{source}"
            );
        }
        let procedures = lower_php(
            "<?php $x = $_GET['u']; $f = fn() => $x; function f() {} class C { function m() {} } sink($f());",
        );
        let file = &procedures[0];
        assert_eq!(file.kind, ProcedureKind::Initializer);
        assert_eq!(file.captures.len(), 1);
        assert_eq!(
            procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Lambda)
                .unwrap()
                .lexical_parent,
            Some(file.id)
        );
        assert_eq!(
            procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Function)
                .unwrap()
                .lexical_parent,
            None
        );
        assert_eq!(file.source_range_holes.len(), 3);
        let conditional = lower_php("<?php if (!function_exists('f')) { function f() {} }");
        let f = conditional
            .iter()
            .find(|p| p.kind == ProcedureKind::Function)
            .expect("conditional function");
        assert_eq!(f.lexical_parent, None);
        let nested = lower_php("<?php function outer() { function inner() {} }");
        let outer = nested
            .iter()
            .find(|p| p.kind == ProcedureKind::Function)
            .unwrap();
        let inner = nested
            .iter()
            .find(|p| p.kind == ProcedureKind::LocalFunction)
            .unwrap();
        assert_eq!(inner.lexical_parent, Some(outer.id));
        let source = "<?php $x = 1; new class($x) { public function m() {} };";
        let anonymous = lower_php(source);
        let file = anonymous
            .iter()
            .find(|p| p.kind == ProcedureKind::Initializer)
            .unwrap();
        let argument = source.find("$x)").unwrap() as u32;
        let body = source.find("{ public").unwrap() as u32;
        assert!(
            file.source_range_holes
                .iter()
                .any(|hole| hole.start_byte() == body)
        );
        assert!(
            !file
                .source_range_holes
                .iter()
                .any(|hole| hole.start_byte() <= argument && argument < hole.end_byte())
        );
        let source = "<?php $x = $_GET['u']; new class(fn() => $x) { public function m() {} };";
        let anonymous = lower_php(source);
        let file = anonymous
            .iter()
            .find(|p| p.kind == ProcedureKind::Initializer)
            .unwrap();
        let method = anonymous
            .iter()
            .find(|p| p.kind == ProcedureKind::Method)
            .unwrap();
        let lambda = anonymous
            .iter()
            .find(|p| p.kind == ProcedureKind::Lambda)
            .unwrap();
        assert_eq!(method.lexical_parent, None);
        assert_eq!(lambda.lexical_parent, Some(file.id));
        assert_eq!(
            file.captures
                .iter()
                .filter(|capture| capture.target == lambda.id)
                .count(),
            1
        );
        let lambda_start = source.find("fn()").unwrap() as u32;
        let class_body = source.find("{ public").unwrap() as u32;
        assert!(
            file.source_range_holes
                .iter()
                .any(|hole| hole.start_byte() == class_body)
        );
        assert!(
            !file
                .source_range_holes
                .iter()
                .any(|hole| hole.start_byte() <= lambda_start && lambda_start < hole.end_byte())
        );

        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        for source in [
            "<?php namespace A\\ { function f() {} }",
            "<?php namespace A\\ { sink(1); }",
            "<?php namespace 123 { function f() {} }",
            "<?php namespace 123 { sink(1); }",
        ] {
            let tree = parser.parse(source, None).unwrap();
            let namespace = named_children(tree.root_node())
                .into_iter()
                .find(|node| node.kind() == "namespace_definition")
                .expect(source);
            assert!(
                namespace.has_error(),
                "{source}: {}",
                tree.root_node().to_sexp()
            );
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .expect(source);
            assert!(
                file.gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::NormalControlFlow),
                "{source}"
            );
        }
        for source in [
            "<?php namespace Foo { function f() {}",
            "<?php namespace Foo { sink($_GET['x']);",
        ] {
            let tree = parser.parse(source, None).unwrap();
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .expect(source);
            assert_eq!(
                file.gaps
                    .iter()
                    .filter(|gap| {
                        gap.subject == SemanticGapSubject::Procedure
                            && gap.capability == SemanticCapability::NormalControlFlow
                            && gap.kind == SemanticGapKind::Unsupported
                    })
                    .count(),
                1,
                "{source}"
            );
            if source.contains("sink") {
                assert_eq!(
                    file.call_sites.len(),
                    1,
                    "{source}: {}",
                    tree.root_node().to_sexp()
                );
            }
        }
        for source in [
            "<?php function f() { $x = ; }",
            "<?php class C { function f() { $x = ; } }",
        ] {
            assert!(
                lower_php(source)
                    .iter()
                    .all(|p| p.kind != ProcedureKind::Initializer),
                "{source}"
            );
        }
        for source in ["<?php namespace ;", "<?php namespace 123;"] {
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .expect(source);
            assert!(
                file.gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::NormalControlFlow),
                "{source}"
            );
        }
        for source in [
            "<?php namespace ; sink(1);",
            "<?php namespace 123; sink(1);",
        ] {
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .expect(source);
            assert!(!file.call_sites.is_empty(), "{source}");
            assert!(
                file.gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::NormalControlFlow),
                "{source}"
            );
        }
        for (source, expect_gap) in [
            ("<?php declare(encoding='UTF-8') { sink(1); }", false),
            ("<?php declare(strict_types=1) { sink(1); }", true),
            ("<?php declare(encoding='UTF-8'): enddeclare;", false),
            ("<?php declare(strict_types=1): enddeclare;", true),
            ("<?php declare(strict_types=1) {}", true),
        ] {
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .unwrap();
            for capability in [
                SemanticCapability::NormalControlFlow,
                SemanticCapability::Calls,
                SemanticCapability::ExceptionalControlFlow,
            ] {
                let gap = file
                    .gaps
                    .iter()
                    .any(|g| g.capability == capability && g.detail.contains("tick"));
                assert_eq!(gap, expect_gap, "{source}, {capability:?}");
            }
        }
        for source in [
            "<?php declare(strict_types=1);",
            "<?php declare(encoding='UTF-8');",
        ] {
            assert!(
                lower_php(source)
                    .iter()
                    .all(|p| p.kind != ProcedureKind::Initializer),
                "{source}"
            );
        }
        for source in ["<?php if ($c) { ???; sink(1); }", "<?php { ???; sink(1); }"] {
            let tree = parser.parse(source, None).unwrap();
            let mut stack = vec![tree.root_node()];
            let mut verified = false;
            while let Some(node) = stack.pop() {
                if node.kind() == "compound_statement" {
                    let children = named_children(node);
                    if children.iter().any(Node::is_error)
                        && children
                            .iter()
                            .any(|child| child.kind() == "expression_statement")
                    {
                        verified = true;
                    }
                }
                stack.extend(named_children(node));
            }
            assert!(verified, "{source}: {}", tree.root_node().to_sexp());
            let procedures = lower_php(source);
            let file = procedures
                .iter()
                .find(|p| p.kind == ProcedureKind::Initializer)
                .unwrap();
            assert!(
                file.gaps
                    .iter()
                    .any(|g| g.capability == SemanticCapability::NormalControlFlow),
                "{source}"
            );
        }
        let ticks = lower_php("<?php declare(ticks=1);");
        let file = ticks
            .iter()
            .find(|p| p.kind == ProcedureKind::Initializer)
            .unwrap();
        for capability in [
            SemanticCapability::NormalControlFlow,
            SemanticCapability::Calls,
            SemanticCapability::ExceptionalControlFlow,
        ] {
            assert!(
                file.gaps.iter().any(|g| g.capability == capability),
                "{capability:?}"
            );
        }
    }

    #[test]
    #[hardwon("#21540: comments in PHP call arguments displaced positional arguments")]
    fn php_call_arguments_skip_comments() {
        let source = "<?php function f($x) { sink(/* c */ $x); new class(/* c */ $x) {}; }";
        let procedures = lower_php(source);
        let function = procedures
            .iter()
            .find(|p| p.kind == ProcedureKind::Function)
            .expect("enclosing function");
        assert_eq!(function.call_sites.len(), 2);
        for call in &function.call_sites {
            assert_eq!(call.arguments.len(), 1);
            let value = &function.values[call.arguments[0].value.index()];
            let span = function.source_mappings[value.source.index()]
                .locator
                .anchor()
                .span();
            assert_eq!(
                source.get(span.start_byte() as usize..span.end_byte() as usize),
                Some("$x")
            );
        }
    }

    #[test]
    #[hardwon("#21540: nested PHP arrow and class yields marked the outer callable as a generator")]
    fn php_nested_yield_belongs_to_inner_callable() {
        let procedures = lower_php(
            "<?php $f = fn() => fn() => yield 1; $g = fn() => new class { function m() { yield 1; } };",
        );
        let mut lambdas = procedures
            .iter()
            .filter(|p| p.kind == ProcedureKind::Lambda)
            .collect::<Vec<_>>();
        lambdas.sort_by_key(|p| p.locator.anchor().span().start_byte());
        assert_eq!(
            lambdas
                .iter()
                .map(|p| p.properties.is_generator)
                .collect::<Vec<_>>(),
            [false, true, false]
        );
        let method = procedures
            .iter()
            .find(|p| p.kind == ProcedureKind::Method)
            .expect("anonymous-class method");
        assert!(method.properties.is_generator);
    }

    #[test]
    #[hardwon("#21619: PHP backticks dropped interpolation control flow")]
    fn php_shell_command_preserves_interpolation_without_output_flow() {
        for command in [
            "`ping $h`",
            "`ping {$h}`",
            "`ping ${h}`",
            "`ping $a[key]`",
            "`ping {$obj->p}`",
            "`whoami`",
        ] {
            for statement in [format!("return {command};"), format!("{command};")] {
                let source = format!("<?php function f($h, $a, $obj) {{ {statement} }}");
                let procedures = lower_php(&source);
                let procedure = procedures.iter().find(|p| p.gaps.iter().any(|g| g.detail.as_ref() == "PHP backtick shell command executes an external process without a synthetic shell_exec call site")).expect("command gap");
                let call = procedure.gaps.iter().find(|g| g.detail.as_ref() == "PHP backtick shell command executes an external process without a synthetic shell_exec call site").unwrap();
                assert_eq!(call.capability, SemanticCapability::Calls);
                assert_eq!(call.kind, SemanticGapKind::Unsupported);
                assert!(procedure.gaps.iter().any(|g| g.point == call.point
                    && g.capability == SemanticCapability::ExceptionalControlFlow
                    && g.kind == SemanticGapKind::Unknown));
                let result = procedure
                    .gaps
                    .iter()
                    .find_map(|g| match g.subject {
                        SemanticGapSubject::Value(value)
                            if g.point == call.point
                                && g.capability == SemanticCapability::Values
                                && g.kind == SemanticGapKind::Unknown =>
                        {
                            Some(value)
                        }
                        _ => None,
                    })
                    .expect("unmodeled output");
                assert!(procedure.points.iter().flat_map(|p| &p.events).all(|event| !matches!(event.effect, SemanticEffect::ValueFlow { target, .. } if target == result)));
                assert!(
                    !procedure
                        .gaps
                        .iter()
                        .any(|g| g.capability == SemanticCapability::NormalControlFlow
                            && g.kind == SemanticGapKind::Unsupported)
                );
                assert!(
                    procedure
                        .control_edges
                        .iter()
                        .any(|edge| edge.source_point == call.point
                            && edge.kind == ControlEdgeKind::Normal)
                );
            }
        }
    }

    #[test]
    #[hardwon("#21619: shell command interpolation can invoke __toString")]
    fn php_shell_command_interpolation_magic_dispatch() {
        for (parameter, expected) in [("$h", true), ("int $h", false)] {
            let source = format!("<?php function f({parameter}) {{ return `ping {{$h}}`; }}");
            let procedures = lower_php(&source);
            assert_eq!(
                procedures.iter().flat_map(|p| &p.gaps).any(|gap| gap
                    .detail
                    .contains("shell command interpolation conversion may invoke magic")),
                expected,
                "{parameter}"
            );
            if expected {
                let procedure = procedures
                    .iter()
                    .find(|p| {
                        p.gaps.iter().any(|g| {
                            g.detail
                                .contains("shell command interpolation conversion may invoke magic")
                        })
                    })
                    .unwrap();
                let conversion = procedure
                    .gaps
                    .iter()
                    .find(|g| {
                        g.detail
                            .contains("shell command interpolation conversion may invoke magic")
                    })
                    .unwrap()
                    .point;
                let command = procedure
                    .gaps
                    .iter()
                    .find(|g| g.detail.starts_with("PHP backtick shell command executes"))
                    .unwrap()
                    .point;
                let gap = procedure
                    .gaps
                    .iter()
                    .find(|g| g.point == conversion && g.capability == SemanticCapability::Calls)
                    .unwrap();
                for impact in [
                    SemanticGapImpact::ValueFlow,
                    SemanticGapImpact::Aliasing,
                    SemanticGapImpact::HeapRead,
                    SemanticGapImpact::HeapWrite,
                ] {
                    assert!(gap.impacts.contains(impact), "{impact:?}");
                }
                assert_ne!(conversion, command);
                assert!(
                    procedure
                        .control_edges
                        .iter()
                        .any(|edge| edge.source_point == conversion
                            && edge.target_point == command
                            && edge.kind == ControlEdgeKind::Normal)
                );
            }
        }
    }

    #[test]
    #[hardwon("#21619: shell interpolation conversions must precede later operand evaluation")]
    fn php_shell_conversions_interleave_with_operands() {
        for (parameters, expected) in [("$a, $b", true), ("int $a, int $b", false)] {
            let source = format!("<?php function f({parameters}) {{ return `cmd $a $b`; }}");
            let procedures = lower_php(&source);
            let procedure = procedures
                .iter()
                .find(|p| {
                    p.gaps
                        .iter()
                        .any(|g| g.detail.starts_with("PHP backtick shell command executes"))
                })
                .unwrap();
            let conversions: Vec<_> = procedure
                .gaps
                .iter()
                .filter(|g| {
                    g.detail
                        .starts_with("shell command interpolation conversion may invoke magic")
                })
                .collect();
            if !expected {
                assert!(conversions.is_empty());
                continue;
            }
            assert_eq!(conversions.len(), 2);
            let span_text = |source_id: SourceMappingId| {
                let span = procedure.source_mappings[source_id.index()]
                    .locator
                    .anchor()
                    .span();
                &source[span.start_byte() as usize..span.end_byte() as usize]
            };
            let a = conversions
                .iter()
                .find(|g| span_text(g.source) == "$a")
                .unwrap()
                .point;
            let b = conversions
                .iter()
                .find(|g| span_text(g.source) == "$b")
                .unwrap()
                .point;
            let read_point = |name: &str| {
                procedure
                    .points
                    .iter()
                    .find(|point| {
                        point.events.iter().any(|event| match event.effect {
                            SemanticEffect::ValueFlow { target, .. } => {
                                span_text(procedure.values[target.index()].source) == name
                            }
                            _ => false,
                        })
                    })
                    .unwrap()
                    .id
            };
            let reaches = |from, to| {
                let mut pending = vec![from];
                let mut seen = std::collections::HashSet::new();
                while let Some(point) = pending.pop() {
                    if point == to {
                        return true;
                    }
                    if seen.insert(point) {
                        pending.extend(
                            procedure
                                .control_edges
                                .iter()
                                .filter(|edge| edge.source_point == point)
                                .map(|edge| edge.target_point),
                        );
                    }
                }
                false
            };
            let read_a = read_point("$a");
            let read_b = read_point("$b");
            assert!(reaches(read_a, a) && reaches(a, read_b) && reaches(read_b, b));
            assert!(!reaches(read_b, a));
        }
    }

    #[test]
    fn php_shell_scalar_parameter_and_local_need_no_conversion_gap() {
        let procedures =
            lower_php("<?php function a(int $x) { $safe = 'ok'; return `cmd $x $safe`; }");
        assert!(
            procedures
                .iter()
                .flat_map(|p| &p.gaps)
                .any(|g| g.detail.starts_with("PHP backtick shell command executes"))
        );
        assert!(!procedures.iter().flat_map(|p| &p.gaps).any(|g| {
            g.detail
                .starts_with("shell command interpolation conversion")
        }));
    }

    #[test]
    #[hardwon("#21619: braced PHP string interpolation treated a constant lookup as a literal key")]
    fn php_interpolation_bare_index_names_respect_braces() {
        for (expression, literal) in [
            ("`echo $a[KEY]`", true),
            ("`echo {$a[KEY]}`", false),
            ("\"echo $a[KEY]\"", true),
            ("\"echo {$a[KEY]}\"", false),
            ("<<<SQL\necho $a[KEY]\nSQL", true),
            ("<<<SQL\necho {$a[KEY]}\nSQL", false),
            ("`echo {$a[KEY][0]}`", false),
            ("`echo {$obj->a[KEY]}`", false),
        ] {
            let source = format!("<?php function f(array $a, $obj) {{ return {expression}; }}");
            let mut parser = tree_sitter::Parser::new();
            parser
                .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
                .unwrap();
            let tree = parser.parse(&source, None).unwrap();
            assert!(
                !tree.root_node().has_error(),
                "{expression}: {}",
                tree.root_node().to_sexp()
            );
            let mut stack = vec![tree.root_node()];
            let mut keys = Vec::new();
            while let Some(node) = stack.pop() {
                if node.kind() == "name" && node_text(&source, node) == Some("KEY") {
                    keys.push(node);
                }
                let mut cursor = node.walk();
                stack.extend(node.named_children(&mut cursor));
            }
            let [key] = keys.as_slice() else {
                panic!("expected one key in {expression}")
            };
            assert_eq!(
                php_constant_key(&source, *key).as_deref(),
                literal.then_some("s:KEY"),
                "{expression}"
            );
            let procedures = lower_php(&source);
            let gaps = procedures
                .iter()
                .flat_map(|p| &p.gaps)
                .filter(|gap| {
                    gap.detail.as_ref() == "PHP computed element key identity is not proven"
                })
                .count();
            assert_eq!(gaps > 0, !literal, "{expression}: {procedures:#?}");
        }
    }

    #[test]
    fn strict_temporary_census_fixture_family() {
        let fixtures = [
            (
                "expressions",
                "<?php function f($a, $b) { return ($a + $b) * ($a - $b); }",
            ),
            (
                "closures",
                "<?php function f($x) { $g = function($y) use ($x) { return $x + $y; }; return $g($x); }",
            ),
            (
                "exceptions",
                "<?php function f($x) { try { throw $x; } catch (Exception $e) { handle($e); } finally { cleanup(); } }",
            ),
            (
                "conditionals",
                "<?php function f($a, $b, $c) { if ($a && $b) { $x = $a ? $b : $c; } elseif ($b || $c) { $x = $b ?? $c; } else { $x = $c; } return $x; }",
            ),
            (
                "assignments",
                "<?php function f($obj, $xs, $a, $b) { $a += $b; $obj->value = $a; $xs[0] = $b; return $obj->value + $xs[0]; }",
            ),
            (
                "loops",
                "<?php function f($xs) { foreach ($xs as $x) { if ($x) continue; break; } while ($xs) { array_pop($xs); if ($xs) break; } return $xs; }",
            ),
            // Destructuring and unbound local reads lack Value gaps; tracked separately.
            (
                "class",
                "<?php class C { function method($x) { return $this->value($x); } }",
            ),
        ];
        let mut failures = Vec::new();
        let mut procedure_counts = Vec::new();
        for (name, source) in fixtures {
            let procedures = lower_php(source);
            procedure_counts.push((name, procedures.len()));
            for procedure in procedures {
                let reads = procedure.strict_temporary_census();
                if !reads.is_empty() {
                    failures.push((name, format!("{:?}", procedure.locator), reads));
                }
            }
        }
        // Every lowered callable, nested ones included, must reach the census.
        assert_eq!(
            procedure_counts,
            [
                ("expressions", 1),
                ("closures", 2),
                ("exceptions", 1),
                ("conditionals", 1),
                ("assignments", 1),
                ("loops", 1),
                ("class", 1),
            ]
        );
        assert!(failures.is_empty(), "uncovered reads: {failures:#?}");
    }

    #[test]
    #[hardwon("#18787: unpacked PHP member and constructor calls gained a false exact arity")]
    fn php_unpack_has_no_positional_arity() {
        let source = "<?php $o->m(...$xs); new C(...$xs); $o->m($xs); new C($xs);";
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut nodes = Vec::new();
        walk_named_tree_preorder(tree.root_node(), true, |node| {
            if matches!(
                node.kind(),
                "member_call_expression" | "object_creation_expression"
            ) {
                nodes.push(node);
            }
            WalkControl::Continue
        });
        assert_eq!(nodes.len(), 4);
        assert_eq!(
            nodes
                .iter()
                .map(|node| php_positional_call_arity(*node))
                .collect::<Vec<_>>(),
            [None, None, Some(1), Some(1)]
        );
    }

    #[test]
    #[hardwon("#19246: direct inline closure calls had unknown targets")]
    fn php_inline_closure_call_targets() {
        let procedures = lower_php(
            r"<?php function outer() {
            (function () {})();
            ((fn() => 1))();
            (static function () {})();
            (static fn() => 1)();
            $f = function () {}; $f();
            (function () { yield 1; })();
            (fn() => fn() => yield 1)();
        }",
        );
        let parent = &procedures[0];
        assert_eq!(parent.call_sites.len(), 7);
        for call in &parent.call_sites[..4] {
            let CallableTargetResolution::Proven(CallableTarget::Local(target)) =
                call.declared_targets
            else {
                panic!("inline target was not proven: {:?}", call.declared_targets);
            };
            assert!(procedures.iter().any(|procedure| procedure.id == target));
            assert!(
                parent
                    .points
                    .iter()
                    .flat_map(|point| &point.events)
                    .any(|event| matches!(
                        &event.effect,
                        SemanticEffect::CallableCreation { result, callable }
                            if *result == call.callee && callable.targets == call.declared_targets
                    ))
            );
        }
        assert_eq!(
            parent.call_sites[4].declared_targets,
            CallableTargetResolution::Unknown
        );
        // Calling an inline generator only creates it, so its body is not a
        // proven call target.
        assert_eq!(
            parent.call_sites[5].declared_targets,
            CallableTargetResolution::Unknown
        );
        // The outer arrow runs at once and returns the inner generator
        // closure, so it is not a generator itself.
        assert!(matches!(
            parent.call_sites[6].declared_targets,
            CallableTargetResolution::Proven(CallableTarget::Local(_))
        ));
    }

    #[test]
    #[hardwon(
        "#21606: PHP closures using $this must not fail semantic analysis of sibling procedures"
    )]
    fn php_receiver_capture_gaps_are_distinct_from_callable_targets() {
        let procedures =
            lower_php("<?php class A { function f() { return function() { return $this->p; }; } }");
        assert!(procedures.iter().any(|p| {
            p.gaps.iter().any(|g| {
                g.capability == SemanticCapability::Captures
                    && g.kind == SemanticGapKind::Unknown
                    && matches!(g.subject, SemanticGapSubject::Value(_))
            })
        }));
        assert!(procedures.iter().any(|p| {
            p.gaps.iter().any(|g| {
                g.capability == SemanticCapability::Captures
                    && g.kind == SemanticGapKind::Unsupported
                    && matches!(g.subject, SemanticGapSubject::Procedure)
            })
        }));
        assert!(
            !procedures
                .iter()
                .flat_map(|p| &p.gaps)
                .any(|g| g.capability == SemanticCapability::CallableReferences
                    && g.kind == SemanticGapKind::Unknown)
        );
    }

    #[test]
    #[hardwon("#19149: PHP closure captures were absent from executable value flow")]
    fn php_closure_snapshots_keep_capture_boundaries() {
        let source = r"<?php function outer($x, $bar) {
            $a = function() use ($x) { sink($x); $x = 2; }; $a();
            $b = fn() => sink($x); $b();
            $c = fn() => fn() => sink($x); $c();
        }";
        let procedures = lower_php(source);
        assert!(procedures.len() >= 5);
        for procedure in &procedures {
            let reads =
                brokk_bifrost_semantic::analyzer::semantic::ir::uncovered_consumed_temporaries(
                    procedure,
                    &[],
                );
            assert!(reads.is_empty(), "uncovered: {reads:#?}");
        }
        let captures: usize = procedures.iter().map(|p| p.captures.len()).sum();
        assert_eq!(
            captures, 4,
            "only use, arrow and nested-arrow relay capture x"
        );
        for parent in &procedures {
            for capture in &parent.captures {
                assert_eq!(capture.mode, CaptureMode::Value);
                assert!(matches!(capture.captured, CaptureSource::Value(_)));
                let point = &parent.points[capture.point.index()];
                assert!(point.events.iter().any(|event| matches!(&event.effect, SemanticEffect::CaptureBind { capture: id } if *id == capture.id)));
                assert!(point.events.iter().any(|event| matches!(&event.effect, SemanticEffect::CallableCreation { result, callable } if *result == capture.callable && callable.environment == Some(capture.environment) && callable.targets == CallableTargetResolution::Proven(CallableTarget::Local(capture.target)))));
                assert!(
                    parent
                        .allocations
                        .iter()
                        .any(|a| a.id == capture.environment
                            && a.kind == AllocationKind::ClosureEnvironment)
                );
                let child = procedures.iter().find(|p| p.id == capture.target).unwrap();
                assert!(child.points.iter().flat_map(|p| &p.events).any(|event| matches!(&event.effect, SemanticEffect::MemoryLoad { kind: MemoryAccessKind::Capture, location, result } if *location == capture.destination && child.values[result.index()].kind == SemanticValueKind::Local && child.values[result.index()].static_type_class == StaticTypeClass::Unknown)));
            }
        }
        let parent = &procedures[0];
        let captured_parameter = parent
            .captures
            .iter()
            .find_map(|c| match c.captured {
                CaptureSource::Value(value)
                    if matches!(
                        parent.values[value.index()].kind,
                        SemanticValueKind::Parameter { .. }
                    ) =>
                {
                    Some(value)
                }
                _ => None,
            })
            .expect("outer parameter is captured");
        assert!(!parent.points.iter().flat_map(|p| &p.events).any(|event| matches!(event.effect, SemanticEffect::Assignment { target, .. } if target == captured_parameter)));
        let static_property = lower_php("<?php function outer($bar) { $d = fn() => Foo::$bar; }");
        assert!(static_property.iter().all(|p| p.captures.is_empty()));
        for body in [
            "$f = function() use (&$x) { sink($x); };",
            "$f = function() { return fn() => $x; };",
            "$f = function() use ($missing) { sink($missing); };",
            "$f = fn() => $$x;",
            "$f = fn() => get_defined_vars();",
            "$f = fn() => $this;",
        ] {
            let negative = lower_php(&format!("<?php function outer($x) {{ {body} }}"));
            assert!(
                negative
                    .iter()
                    .flat_map(|p| &p.gaps)
                    .any(|g| g.capability == SemanticCapability::Captures),
                "missing capture gap: {body}"
            );
        }
        let shadow = lower_php("<?php function outer($x) { $f = fn($x) => $x; }");
        assert!(shadow.iter().all(|p| p.captures.is_empty()));
        for expression in ["($x = $x + 1)", "[$y = 1, $x][1]", "($x = 1)"] {
            let source = format!("<?php function outer($x, $y) {{ return fn() => {expression}; }}");
            let procedures = lower_php(&source);
            let parent = &procedures[0];
            let capture = parent
                .captures
                .iter()
                .find(|capture| {
                    let CaptureSource::Value(value) = capture.captured else {
                        return false;
                    };
                    let span = parent.source_mappings[parent.values[value.index()].source.index()]
                        .locator
                        .anchor()
                        .span();
                    source.get(span.start_byte() as usize..span.end_byte() as usize) == Some("$x")
                })
                .expect("arrow captures the outer $x parameter");
            assert!(parent.points[capture.point.index()].events.iter().any(|event| matches!(event.effect, SemanticEffect::CaptureBind { capture: id } if id == capture.id)));
            let arrow = procedures.iter().find(|p| p.id == capture.target).unwrap();
            let loaded = arrow
                .points
                .iter()
                .flat_map(|p| &p.events)
                .find_map(|event| match event.effect {
                    SemanticEffect::MemoryLoad {
                        kind: MemoryAccessKind::Capture,
                        location,
                        result,
                    } if location == capture.destination => Some(result),
                    _ => None,
                })
                .expect("capture slot is loaded");
            if expression != "($x = 1)" {
                let read_offset = source.rfind("$x").unwrap();
                assert!(
                    arrow
                        .points
                        .iter()
                        .flat_map(|p| &p.events)
                        .any(|event| match event.effect {
                            SemanticEffect::ValueFlow {
                                kind: ValueFlowKind::Local,
                                source: from,
                                target,
                            } if from == loaded => {
                                let span = arrow.source_mappings
                                    [arrow.values[target.index()].source.index()]
                                .locator
                                .anchor()
                                .span();
                                span.start_byte() as usize == read_offset
                            }
                            _ => false,
                        }),
                    "arrow read of $x flows from the capture load: {expression}"
                );
            }
        }
        let relay_reference = lower_php(
            "<?php function outer($x) { $f = fn() => function() use (&$x) { sink($x); }; }",
        );
        assert_eq!(
            relay_reference
                .iter()
                .map(|p| p.captures.len())
                .sum::<usize>(),
            2,
            "the arrow snapshots the name and its child captures it by reference"
        );
        assert_eq!(
            relay_reference
                .iter()
                .flat_map(|p| &p.captures)
                .filter(|c| c.mode == CaptureMode::Unknown)
                .count(),
            1,
            "only the by-reference capture is unknown"
        );
        let root_closure = lower_php("<?php $f = fn() => $missing;");
        assert!(
            root_closure
                .iter()
                .flat_map(|p| &p.gaps)
                .any(|g| g.capability == SemanticCapability::Captures)
        );
        let receiver_relay =
            lower_php("<?php class C { function f() { return fn() => fn() => $this; } }");
        assert!(
            receiver_relay
                .iter()
                .filter(|p| p.kind == ProcedureKind::Lambda
                    && p.gaps
                        .iter()
                        .any(|g| g.capability == SemanticCapability::Captures))
                .count()
                >= 2
        );
    }

    #[test]
    #[hardwon("#19149: PHP magic constants were consumed as undefined temporaries")]
    fn php_magic_constants_have_definitions_and_require_expression_names() {
        let source = r"<?php function f() {
            sink(__FILE__, __dir__, __LINE__, __class__, __TRAIT__, __method__, __FUNCTION__, __namespace__);
            sink(\__FILE__, Foo::__FILE__);
        }";
        let positive_source = source.replace("sink(\\__FILE__, Foo::__FILE__);", "");
        let procedures = lower_php(&positive_source);
        assert!(!procedures.is_empty());
        for procedure in &procedures {
            let reads =
                brokk_bifrost_semantic::analyzer::semantic::ir::uncovered_consumed_temporaries(
                    procedure,
                    &[],
                );
            assert!(reads.is_empty(), "{reads:#?}");
        }
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .unwrap();
        let tree = parser.parse(source, None).unwrap();
        let mut stack = vec![tree.root_node()];
        let mut constants = 0;
        let mut rejected = 0;
        while let Some(node) = stack.pop() {
            if node.kind() == "name"
                && node_text(source, node)
                    .is_some_and(|text| brokk_bifrost_php::php_magic_constant(text).is_some())
            {
                if php_magic_constant_expression(source, node) {
                    constants += 1;
                } else {
                    rejected += 1;
                }
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        assert_eq!(constants, 8);
        assert_eq!(rejected, 2);
    }

    #[test]
    #[hardwon("#18957: PHP consumed temporary results lacked definitions")]
    fn php_consumed_results_have_definitions() {
        let source = r#"<?php
class Foo {
    function f($a, $b, $fn, $args) {
        $x = $a === $b; $x = $a instanceof Foo;
        $x = $a && $b; $x = $a || $b; $x = !$a; $x = (bool)$a;
        $x = print $a; $x = []; $x = array($a);
        $x = Foo::class; $x = self::class; $x = static::class; $x = namespace\Foo::class;
        $x = ++$a; $x = $a++; $x = --$a; $x = $a--;
        $x = $fn(...); $x = Foo::m(...);
        $x = $a ?? ($fn($a) ? $a : $b); $x = ($a) ?? @$b;
        $x = ($a ? (!false) : $b) ?: $fn; $x = ($a ? (true) : $b) ?: $fn;
        try { throw $a; } catch (E $e) { $fn($e); }
        return $x;
    }
}
"#;
        let procedures = lower_php(source);
        assert!(!procedures.is_empty());
        for procedure in &procedures {
            let reads =
                brokk_bifrost_semantic::analyzer::semantic::ir::uncovered_consumed_temporaries(
                    procedure,
                    &[],
                );
            assert!(reads.is_empty(), "uncovered reads: {reads:?}");
            let strict_reads = procedure.strict_temporary_census();
            assert!(
                strict_reads.is_empty(),
                "strict uncovered reads: {strict_reads:?}"
            );
        }
        assert!(procedures.iter().flat_map(|p| &p.values).any(|v| matches!(&v.kind, SemanticValueKind::LanguageDefined(label) if label.as_ref() == "php.array_value")));
        let procedure = &procedures[0];
        let catch_local = procedure
            .values
            .iter()
            .find(|v| {
                let span = procedure.source_mappings[v.source.index()]
                    .locator
                    .anchor()
                    .span();
                v.kind == SemanticValueKind::Local
                    && source.get(span.start_byte() as usize..span.end_byte() as usize)
                        == Some("$e")
            })
            .expect("catch binder local");
        assert!(
            !brokk_bifrost_semantic::analyzer::semantic::ir::defined_values(procedure)
                .contains(&catch_local.id)
        );
        assert!(procedure.points.iter().flat_map(|p| &p.events).any(|event| matches!(event.effect,
            SemanticEffect::ValueFlow { kind: ValueFlowKind::Local, source, .. } if source == catch_local.id)));
    }

    /// The one procedure's program point and control edge counts, which say
    /// that the arms were lowered and how many decisions the body kept.
    fn lowered_shape(source: &str) -> (usize, usize) {
        let mut procedures = lower_php(source);
        assert_eq!(
            procedures.len(),
            1,
            "the fixture declares exactly one procedure"
        );
        let parts = procedures.remove(0);
        (parts.points.len(), parts.control_edges.len())
    }

    /// Comments are tree-sitter extras. They must not change the lowered
    /// control-flow shape for either PHP match arms or switch cases.
    #[test]
    #[hardwon("25ff2ab51418: comments in PHP match bodies aborted semantic lowering")]
    fn commented_control_bodies_lower_like_their_comment_free_spelling() {
        let match_baseline = lowered_shape(
            "<?php\nfunction pick(string $t): int {\n    return match ($t) {\n        'a', 'b' => 1,\n        default => 0,\n    };\n}\n",
        );

        for (position, source) in [
            (
                "leading line comment",
                "<?php\nfunction pick(string $t): int {\n    return match ($t) {\n        // leading\n        'a', 'b' => 1,\n        default => 0,\n    };\n}\n",
            ),
            (
                "between-arm block comment",
                "<?php\nfunction pick(string $t): int {\n    return match ($t) {\n        'a', 'b' => 1,\n        /* between */\n        default => 0,\n    };\n}\n",
            ),
            (
                "trailing line comment",
                "<?php\nfunction pick(string $t): int {\n    return match ($t) {\n        'a', 'b' => 1,\n        default => 0, // trailing\n    };\n}\n",
            ),
            (
                "comment inside the condition list",
                "<?php\nfunction pick(string $t): int {\n    return match ($t) {\n        'a', /* mid */ 'b' => 1,\n        default => 0,\n    };\n}\n",
            ),
        ] {
            assert_eq!(
                lowered_shape(source),
                match_baseline,
                "a {position} must not change what the match body lowers to"
            );
        }

        let switch_baseline = lowered_shape(
            "<?php\nfunction pick(string $t): int {\n    switch ($t) {\n        case 'a':\n            return 1;\n    }\n    return 0;\n}\n",
        );
        let commented_switch = lowered_shape(
            "<?php\nfunction pick(string $t): int {\n    switch ($t) {\n        // leading\n        case 'a':\n            return 1; // trailing\n    }\n    return 0;\n}\n",
        );
        assert_eq!(commented_switch, switch_baseline);
    }

    /// The constant the condition lowering folds `if (<condition>)` to, or
    /// `None` when it keeps the decision and lowers the condition instead.
    fn folded_condition(condition: &str) -> Option<bool> {
        let source = format!(
            "<?php\nfunction run(): void {{\n    if ({condition}) {{\n        noop();\n    }}\n}}\n"
        );
        let mut parser = tree_sitter::Parser::new();
        parser
            .set_language(&tree_sitter_php::LANGUAGE_PHP.into())
            .expect("PHP grammar must load");
        let tree = parser
            .parse(source.as_str(), None)
            .expect("PHP source must parse");
        let mut statement = None;
        brokk_bifrost_core::analyzer::tree_walk::walk_named_tree_preorder(
            tree.root_node(),
            true,
            |node| {
                if node.kind() == "if_statement" {
                    statement = Some(node);
                    WalkControl::Break
                } else {
                    WalkControl::Continue
                }
            },
        );
        let statement = statement.expect("if statement");
        let condition = statement
            .child_by_field_name("condition")
            .expect("if condition");
        php_folded_boolean_constant(source.as_str(), condition)
    }

    #[test]
    #[hardwon("#2663: wrapped and case-varied PHP booleans left impossible branches reachable")]
    fn constant_boolean_conditions_fold_through_their_wrappers() {
        for (condition, value) in [
            ("false", false),
            ("true", true),
            ("!false", true),
            ("!true", false),
            ("!!false", false),
            ("(false)", false),
            ("((true))", true),
            ("(!(false))", true),
            // PHP spells both constants case-insensitively.
            ("FALSE", false),
            ("False", false),
            ("TRUE", true),
            ("!FALSE", true),
        ] {
            assert_eq!(
                folded_condition(condition),
                Some(value),
                "`if ({condition})` is the constant {value}"
            );
        }
    }

    #[test]
    #[hardwon("#2663: opaque PHP conditions were incorrectly folded as constants")]
    fn non_constant_conditions_keep_their_decision() {
        for condition in [
            "$flag",
            "!$flag",
            "$flag === false",
            "is_ready()",
            "!is_ready()",
            "$flag && false",
            // Truthiness of a non-boolean literal is a separate normalization
            // this adapter does not claim.
            "-1",
            "0",
            "\"false\"",
        ] {
            assert_eq!(
                folded_condition(condition),
                None,
                "`if ({condition})` is not a folded constant"
            );
        }
    }

    /// PHP casts an array key string to an integer only when the string is the
    /// canonical decimal representation of one. The pairs that must meet and
    /// the near misses that must not are both part of the contract: an
    /// over-eager cast merges cells PHP keeps apart, and a missing one splits
    /// a cell PHP keeps together.
    #[test]
    #[hardwon(
        "#2663: PHP array key canonicalization must preserve the correct integer and string identities"
    )]
    fn php_array_key_strings_cast_exactly_when_php_casts_them() {
        for (text, expected) in [
            ("0", Some(0)),
            ("7", Some(7)),
            ("-1", Some(-1)),
            ("1234567890", Some(1_234_567_890)),
            // A leading zero is not canonical, so the key stays a string and
            // never meets the integer 7.
            ("07", None),
            ("007", None),
            ("00", None),
            // Negative zero, a leading plus, whitespace, and a separator are
            // all spellings PHP leaves as strings.
            ("-0", None),
            ("+1", None),
            (" 7", None),
            ("7 ", None),
            ("1_000", None),
            // Not a decimal integer at all.
            ("", None),
            ("k", None),
            ("0x1F", None),
            ("1.0", None),
            ("-", None),
            // Beyond what an integer key can hold.
            ("99999999999999999999", None),
        ] {
            assert_eq!(
                php_integer_string_key(text),
                expected,
                "PHP array key string {text:?} cast wrongly"
            );
        }
    }

    /// Two spellings of one integer name one cell, so a literal is read for
    /// its value and not its text.
    #[test]
    #[hardwon("#2663: PHP integer literal values must drive constant-branch evaluation correctly")]
    fn php_integer_literals_are_read_by_value() {
        for (text, expected) in [
            ("0", Some(0)),
            ("7", Some(7)),
            ("1000", Some(1000)),
            ("1_000", Some(1000)),
            ("0x1F", Some(31)),
            ("0X1f", Some(31)),
            ("0b1010", Some(10)),
            ("0B1_010", Some(10)),
            ("0o17", Some(15)),
            ("017", Some(15)),
            ("0_1_7", Some(15)),
            // Spellings this reader refuses rather than guesses.
            ("", None),
            ("0x", None),
            ("0b2", None),
            ("019", None),
            ("99999999999999999999", None),
        ] {
            assert_eq!(
                php_integer_literal(text),
                expected,
                "PHP integer literal {text:?} read wrongly"
            );
        }
    }
}
