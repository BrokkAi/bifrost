//! Which sub-expressions of one Rust expression create temporaries, in
//! evaluation order (#13740 slice 1).
//!
//! Only straight-line expressions are decided: an expression whose runtime
//! operands are all evaluated unconditionally, in a fixed order. That excludes
//! any `?`, `return`, `break`, `continue`, `if`, loop, lazy Boolean, macro or
//! block anywhere in the planned prefix (a closure body is its own procedure
//! and is not entered). In such an expression every planned temporary is
//! created before the expression completes, so the end of its temporary scope
//! drops exactly the temporaries that exist.
//!
//! Lifetime extension, assignment order and edition-dependent forms are out of
//! this slice and return `None`, which keeps the producing-point gap the
//! lowering already publishes. A plan never contains a Drop for a form whose
//! temporary scope is unproven.
//!
//! This reads tree-sitter fields only. It never looks at source text.

use brokk_bifrost_core::hash::HashMap;
use brokk_bifrost_rust::ownership::rust_dereference_operand;
use brokk_bifrost_rust::structural::rust_method_call_parts;
use brokk_bifrost_rust::syntax::unwrap_attributes;
use tree_sitter::Node;

use super::{
    RustLoweringError, call_operand_evaluations, first_named_child, is_runtime_leaf,
    runtime_expression_children, rust_literal_or_wildcard_pattern,
};

/// How the value of the whole planned expression is used.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum TemporaryRoot {
    /// An expression statement: the result is discarded.
    Discarded,
    /// A wildcard let discards its result at the end of the statement. The
    /// initializer's own temporaries are not extended by `_`.
    DiscardedLet,
    /// The expression is moved into its consumer (`for` desugars the iterable
    /// into `IntoIterator::into_iter`). A materialized operand is still a
    /// temporary; the moved root itself is not.
    Moved,
}

/// How an operand's value is used by its parent.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Use {
    /// Moved into the parent; no temporary of its own.
    Moved,
    /// A place-expression context: a value expression here is materialized as
    /// a temporary (`&call()`, `call().field`, `*call()`, `call() == x`).
    Place,
    /// The unused result of an expression statement or wildcard let.
    Discarded,
    /// The receiver of a method call. The callee's self mode decides whether
    /// the receiver is borrowed (a temporary here) or moved; lowering cannot
    /// see it, so the fact is published and the ordered consumer resolves it.
    Receiver,
}

/// One planned temporary and the planned evaluation-order position at which
/// its value is created (the completion of its producing expression).
pub(super) struct PlannedTemporary<'tree> {
    pub node: Node<'tree>,
    pub position: usize,
    /// The temporary is the receiver of a method call, so its Drop needs a
    /// proof that the callee borrows rather than consumes it.
    pub receiver: bool,
}

/// One operation inside a planned prefix that can unwind (a call or an
/// implicit runtime operation), with its planned completion position.
pub(super) struct PlannedOperation<'tree> {
    pub node: Node<'tree>,
    pub position: usize,
}

/// The temporaries of one planned expression, in creation order, together with
/// every unwinding operation inside the prefix.
pub(super) struct TemporaryPlan<'tree> {
    pub sites: Vec<PlannedTemporary<'tree>>,
    pub operations: Vec<PlannedOperation<'tree>>,
    /// Operators in the planned prefix whose trait dispatch and result
    /// cleanup must be proven before the plan can publish Drops.
    pub operators: Vec<Node<'tree>>,
}

/// The temporaries of one expression, in creation order, or `None` when the
/// expression is not straight-line or is one of the out-of-scope forms.
pub(super) fn straight_line_temporaries<'tree>(
    root: Node<'tree>,
    root_use: TemporaryRoot,
    value_allocation_leaf: impl Fn(Node<'tree>) -> bool,
    mut step: impl FnMut() -> Result<(), RustLoweringError>,
) -> Result<Option<TemporaryPlan<'tree>>, RustLoweringError> {
    let root = unwrap_attributes(root);
    // A `match` scrutinee is a temporary scope of its own, so it is planned
    // only as the root of the expression this plan owns. A moved iterable
    // would instead require the scrutinee to outlive the match, which is not
    // lowered here.
    let allow_root_match = root_use != TemporaryRoot::Moved;
    // `let _ = &temp()` and aggregate extension are out of scope. A wildcard
    // let does not extend, but its borrow forms stay fail-closed so a slice-2
    // repair cannot silently turn them into statement-end drops.
    let forbid_references = root_use == TemporaryRoot::DiscardedLet;
    let root_usage = match root_use {
        TemporaryRoot::Discarded | TemporaryRoot::DiscardedLet => Use::Discarded,
        TemporaryRoot::Moved => Use::Moved,
    };
    struct Frame<'tree> {
        node: Node<'tree>,
        usage: Use,
        is_root: bool,
        /// Identity of this frame as the consumer of its operands.
        serial: usize,
        /// Serial of the construct that consumes this frame's value, handed
        /// through transparent wrappers.
        consumer: usize,
        children: Vec<(Node<'tree>, Use)>,
        next: usize,
    }
    let Some(children) = evaluation_children(
        root,
        root_usage,
        allow_root_match,
        forbid_references,
        &mut step,
    )?
    else {
        return Ok(None);
    };
    let mut stack = vec![Frame {
        node: root,
        usage: root_usage,
        is_root: allow_root_match,
        serial: 0,
        consumer: 0,
        children,
        next: 0,
    }];
    let mut next_serial = 1_usize;
    // Moved site values created but not yet consumed, grouped by the frame
    // that consumes them. Pending arguments are not modelled, so any other
    // unwinding operation before the consumer refuses the plan.
    let mut pending: HashMap<usize, Vec<usize>> = HashMap::default();
    let mut pending_count = 0_usize;
    let mut sites = Vec::new();
    let mut operations = Vec::new();
    let mut operators = Vec::new();
    let mut next_position = 0_usize;
    while let Some(frame) = stack.last_mut() {
        step()?;
        if let Some(&(child, usage)) = frame.children.get(frame.next) {
            frame.next += 1;
            let child = unwrap_attributes(child);
            // A value-producing operand in a non-moved position must be a
            // planned site or a place expression; otherwise its value may own
            // resources that no site names, so the plan is refused.
            if usage != Use::Moved && !non_moved_operand_is_admitted(child, usage) {
                return Ok(None);
            }
            // The wrapper hands its own use to the inner expression, so a
            // parenthesized root keeps the root match rule.
            let is_root = frame.is_root && frame.node.kind() == "parenthesized_expression";
            let Some(children) =
                evaluation_children(child, usage, is_root, forbid_references, &mut step)?
            else {
                return Ok(None);
            };
            let consumer = if is_transparent_wrapper(frame.node.kind()) {
                frame.consumer
            } else {
                frame.serial
            };
            let serial = next_serial;
            next_serial += 1;
            stack.push(Frame {
                node: child,
                usage,
                is_root,
                serial,
                consumer,
                children,
                next: 0,
            });
            continue;
        }
        let Frame {
            node,
            usage,
            serial,
            consumer,
            ..
        } = stack.pop().expect("the frame was just observed");
        // The lowerer allocates a fresh value for some path leaves even in a
        // place role: `&Guard` for a unit struct with Drop materializes an
        // owned temporary. Slice 1 does not model that allocation in any
        // role, so the plan is refused.
        if value_allocation_leaf(node) {
            return Ok(None);
        }
        // A moved site value stays pending until its consumer runs. If another
        // unwinding operation runs first, the plan is refused: the pending
        // argument's cleanup is not modelled.
        if is_unwinding_operation(node.kind()) {
            let own = pending.get(&serial).map_or(0, Vec::len);
            if pending_count > own {
                return Ok(None);
            }
        }
        if let Some(consumed) = pending.remove(&serial) {
            pending_count -= consumed.len();
        }
        // Every operand moved by value into a pending slot is tracked by
        // role, regardless of its expression kind. Only a literal or a
        // reference expression is exempt: everything else that is pending
        // when an operation can unwind refuses the plan. This covers bindings,
        // field places, paths, unit structs, closures, call results, macro
        // results and aggregate operands alike.
        if serial != 0
            && usage == Use::Moved
            && !is_call_callee_operand(node)
            && !pending_operand_is_exempt(node)
        {
            step()?;
            pending.entry(consumer).or_default().push(node.id());
            pending_count += 1;
        }
        // Nodes complete in evaluation order: operands before their parent.
        // The position is the operation's completion, so a temporary whose
        // producing expression is the same node is not yet live there.
        let position = next_position;
        next_position += 1;
        if is_planned_operator_kind(node.kind()) {
            step()?;
            operators.push(node);
        }
        if is_unwinding_operation(node.kind()) {
            // The lowering looks this operation up once to find the planned
            // cleanup frame its unwind must cross.
            step()?;
            operations.push(PlannedOperation { node, position });
        }
        if usage != Use::Moved && is_temporary_site_kind(node.kind()) {
            // Call lowering binds the parenthesized expression's own value as
            // the receiver, so a receiver site must be that same outermost
            // parenthesis for its Drop owner to name the bound value. Any
            // other use keeps the producing sub-expression.
            sites.push(PlannedTemporary {
                node: if usage == Use::Receiver {
                    outermost_parenthesized_expression(node, root)
                } else {
                    node
                },
                position,
                receiver: usage == Use::Receiver,
            });
        }
    }
    Ok(Some(TemporaryPlan {
        sites,
        operations,
        operators,
    }))
}

/// Whether this expression kind can unwind at its own invocation.
fn is_unwinding_operation(kind: &str) -> bool {
    kind == "call_expression" || super::implicit_runtime_call_reason(kind).is_some()
}

/// Operator forms whose trait dispatch and result cleanup need a proof before
/// a plan can publish Drops.
fn is_planned_operator_kind(kind: &str) -> bool {
    matches!(
        kind,
        "binary_expression"
            | "unary_expression"
            | "assignment_expression"
            | "compound_assignment_expr"
            | "index_expression"
            | "range_expression"
            | "type_cast_expression"
    )
}

/// The kinds this classifier can plan a whole-value temporary for.
fn is_temporary_site_kind(kind: &str) -> bool {
    matches!(
        kind,
        "call_expression" | "struct_expression" | "tuple_expression" | "array_expression"
    )
}

/// A wrapper hands its own use, evaluation and ownership to its inner
/// expression, so a moved site inside it is consumed by the wrapper's own
/// consumer.
///
/// Struct field wrappers are included because a field value is moved into the
/// enclosing struct, not into the `field_initializer`: the initialized field
/// stays pending until the whole struct is constructed. Array and tuple
/// elements are direct operands of their aggregate for the same reason.
fn is_transparent_wrapper(kind: &str) -> bool {
    matches!(
        kind,
        "parenthesized_expression"
            | "generic_function"
            | "field_initializer_list"
            | "field_initializer"
    )
}

/// Whether a call's callee is a plain path: a name or scoped path, possibly
/// wrapped by turbofish. Anything else evaluates a callable value first.
fn call_callee_is_plain_path(function: Node<'_>) -> bool {
    let mut target = unwrap_attributes(function);
    while target.kind() == "generic_function" {
        let Some(inner) = target.child_by_field_name("function") else {
            return false;
        };
        target = unwrap_attributes(inner);
    }
    matches!(
        target.kind(),
        "identifier" | "scoped_identifier" | "scoped_type_identifier"
    )
}

/// Whether a non-moved operand is a form whose value this plan can account
/// for: a planned temporary site, a place expression, a non-dropping value,
/// or a wrapper that hands the same use to its inner expression.
///
/// An operator result, range, cast or closure used as a place/receiver/
/// discarded value can own resources with no site to drop them, so it is
/// refused and the whole plan keeps master's producing-point gaps.
fn non_moved_operand_is_admitted(node: Node<'_>, usage: Use) -> bool {
    let kind = node.kind();
    match kind {
        "call_expression" | "struct_expression" | "tuple_expression" | "array_expression" => true,
        "identifier" | "scoped_identifier" | "self" | "super" | "crate" | "field_expression"
        | "index_expression" => true,
        "unary_expression" => usage == Use::Place && rust_dereference_operand(node).is_some(),
        _ if kind.ends_with("_literal") || matches!(kind, "true" | "false" | "unit_expression") => {
            true
        }
        "reference_expression" | "parenthesized_expression" | "generic_function" => true,
        _ => false,
    }
}

/// Whether a struct literal carries a `..base` update.
fn struct_expression_updates_base(node: Node<'_>) -> bool {
    let Some(body) = node.child_by_field_name("body") else {
        return false;
    };
    let mut cursor = body.walk();
    body.named_children(&mut cursor)
        .any(|child| child.kind() == "base_field_initializer")
}

/// The outermost parenthesized expression wrapping `node` inside `root`.
///
/// Parentheses are transparent to evaluation but not to value identity: the
/// lowering gives each parenthesis its own value, and a call receiver binds
/// that value. A receiver temporary's cleanup must therefore be registered
/// against the same outermost parenthesis.
fn outermost_parenthesized_expression<'tree>(node: Node<'tree>, root: Node<'tree>) -> Node<'tree> {
    let mut site = node;
    let mut cursor = node;
    while let Some(parent) = cursor.parent() {
        if parent.id() == root.id() || parent.kind() != "parenthesized_expression" {
            break;
        }
        site = parent;
        cursor = parent;
    }
    site
}

/// The operands one straight-line expression evaluates, in evaluation order,
/// with the use of each operand. `None` refuses the whole plan.
/// Only a literal or a reference expression is exempt from the pending-move
/// rule. A reference's own temporaries are separate sites; a literal owns
/// nothing. Every other Moved operand is pending while its consumer runs.
fn pending_operand_is_exempt(node: Node<'_>) -> bool {
    matches!(
        unwrap_attributes(node).kind(),
        "integer_literal"
            | "float_literal"
            | "boolean_literal"
            | "true"
            | "false"
            | "char_literal"
            | "string_literal"
            | "raw_string_literal"
            | "reference_expression"
    )
}

/// Whether `node` is the function operand of a call, possibly through a
/// transparent turbofish wrapper. A callee is a callable reference, not an
/// owned value moved into an argument slot, so it is never pending.
fn is_call_callee_operand(node: Node<'_>) -> bool {
    let mut current = node;
    while let Some(parent) = current.parent() {
        match parent.kind() {
            "generic_function" => current = parent,
            "call_expression" => {
                return parent
                    .child_by_field_name("function")
                    .is_some_and(|function| function.id() == current.id());
            }
            _ => return false,
        }
    }
    false
}

fn evaluation_children<'tree>(
    node: Node<'tree>,
    usage: Use,
    is_root: bool,
    forbid_references: bool,
    step: &mut impl FnMut() -> Result<(), RustLoweringError>,
) -> Result<Option<Vec<(Node<'tree>, Use)>>, RustLoweringError> {
    let node = unwrap_attributes(node);
    let kind = node.kind();
    if forbid_references && kind == "reference_expression" {
        return Ok(None);
    }
    if is_runtime_leaf(kind) || kind == "boolean_literal" {
        return Ok(Some(Vec::new()));
    }
    if matches!(kind, "closure_expression" | "shorthand_field_initializer") {
        return Ok(Some(Vec::new()));
    }
    let children = |usage: Use| {
        runtime_expression_children(node)
            .into_iter()
            .map(move |child| (child, usage))
            .collect::<Vec<_>>()
    };
    Ok(match kind {
        // Assignment replaces a place and its RHS/destination order belongs to
        // the assignment slice; keep the master lowering for every shape.
        "assignment_expression" | "compound_assignment_expr" => None,
        // A repeat array evaluates its operand once and may not evaluate it at
        // all for a zero length; the operand's temporary scope needs its own
        // proof, which this slice does not provide.
        "array_expression" if node.child_by_field_name("length").is_some() => None,
        "match_expression" if is_root => {
            let Some(body) = node.child_by_field_name("body") else {
                return Ok(None);
            };
            let mut found_arm = false;
            for arm in brokk_bifrost_core::analyzer::tree_walk::named_children_iter(body) {
                step()?;
                let arm = unwrap_attributes(arm);
                if arm.kind() != "match_arm" {
                    continue;
                }
                found_arm = true;
                // Only a literal or wildcard arm leaves the whole scrutinee
                // behind for the scrutinee's own drop. Any other pattern binds
                // or partially moves it, which keeps the existing explicit
                // binding/shape gaps instead of a whole-value drop.
                if arm
                    .child_by_field_name("pattern")
                    .and_then(rust_literal_or_wildcard_pattern)
                    .is_none()
                {
                    return Ok(None);
                }
            }
            if !found_arm {
                return Ok(None);
            }
            node.child_by_field_name("value")
                .map(|scrutinee| vec![(scrutinee, Use::Place)])
        }
        "call_expression" => {
            let Some(function) = node.child_by_field_name("function") else {
                return Ok(None);
            };
            let receiver = rust_method_call_parts(function).is_some();
            // A computed callee (`make_callback()()`, `(f)()`, `fns[i]()`) is
            // itself a temporary that the invocation borrows; this slice does
            // not model the resulting cleanup or its omission. Only a plain
            // path (possibly with turbofish) or a method receiver is admitted.
            if !receiver && !call_callee_is_plain_path(function) {
                return Ok(None);
            }
            let Ok(evaluations) = call_operand_evaluations(node) else {
                return Ok(None);
            };
            Some(
                evaluations
                    .into_iter()
                    .enumerate()
                    .map(|(index, operand)| {
                        let usage = if receiver && index == 0 {
                            Use::Receiver
                        } else {
                            Use::Moved
                        };
                        (operand, usage)
                    })
                    .collect(),
            )
        }
        // A field projection can move one field out of its base. When the
        // projection itself is consumed (moved, a receiver, or discarded),
        // lowering cannot prove that the base is not partially moved, so the
        // plan is refused and the master producing-point gap remains. Only a
        // place-context projection materializes its base as a whole temporary.
        "field_expression" => {
            if usage != Use::Place {
                return Ok(None);
            }
            Some(children(Use::Place))
        }
        "reference_expression" => Some(children(Use::Place)),
        "index_expression" => {
            let mut operands = children(Use::Moved);
            if let Some(base) = operands.first_mut() {
                base.1 = Use::Place;
            }
            Some(operands)
        }
        // A dereference can move the whole boxed value out of its base for the
        // same reason as a field projection.
        "unary_expression" => {
            if rust_dereference_operand(node).is_some() {
                if usage != Use::Place {
                    return Ok(None);
                }
                Some(children(Use::Place))
            } else {
                Some(children(Use::Moved))
            }
        }
        "binary_expression" => {
            let Some(operator) = node.child_by_field_name("operator") else {
                return Ok(None);
            };
            match operator.kind() {
                // Short-circuit operands are conditionally evaluated.
                "&&" | "||" => None,
                // Comparison operators take both operands by reference.
                "==" | "!=" | "<" | ">" | "<=" | ">=" => Some(children(Use::Place)),
                _ => Some(children(Use::Moved)),
            }
        }
        // The wrapper hands its own use to the inner expression.
        "parenthesized_expression" | "generic_function" => {
            first_named_child(node).map(|child| vec![(child, usage)])
        }
        "array_expression"
        | "tuple_expression"
        | "range_expression"
        | "type_cast_expression"
        | "field_initializer_list"
        | "field_initializer" => Some(children(Use::Moved)),
        // A base initializer is only reached through a struct update, which
        // the struct rule above refuses. Refuse it here as well so no future
        // traversal can plan a whole-value Drop for a partially moved base.
        "base_field_initializer" => None,
        // A struct update moves the base and leaves every field it does not
        // name in the base temporary. That partial move is not modelled here,
        // so the plan is refused and master's producing-point gaps remain.
        "struct_expression" => {
            if struct_expression_updates_base(node) {
                return Ok(None);
            }
            Some(children(Use::Moved))
        }
        // Every other expression either owns control flow, suspends, or is a
        // form this classifier does not prove. Keep the producing-point gap.
        _ => None,
    })
}
