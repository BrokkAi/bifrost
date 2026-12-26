//! Rust-native failure-handler shapes for the empty failure-handler policy.

use brokk_bifrost_analysis::analyzer::reuse_verdict::{ExecutionCause, ReuseVerdict};
use brokk_bifrost_analysis::analyzer::structural::failure_handlers::HandlerBodyGap;

use brokk_bifrost_analysis::analyzer::structural::failure_handlers::HandlerBodyShape;

use brokk_bifrost_analysis::analyzer::structural::failure_handlers::HandlerBodyState;

use brokk_bifrost_analysis::analyzer::structural::failure_handlers::{
    FailureSelection, HandlerIdentityProof, NativeFailureBranch,
};

use brokk_bifrost_core::analyzer::prepared_syntax::PreparedSyntaxTree;

use brokk_bifrost_core::analyzer::model::ProjectFile;

use brokk_bifrost_core::analyzer::model::Range;

use brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer;
use brokk_bifrost_core::analyzer::rust_facts::{RustCfgCondition, RustCfgInstruction};
use brokk_bifrost_core::analyzer::structural::body_relations::{
    BodyState, BodyStateAnswer, classify_body,
};
use brokk_bifrost_core::analyzer::structural::conditional_regions::{
    Activation, ConditionalRegion, ConditionalRegions,
};
use brokk_bifrost_core::analyzer::tree_walk::{
    first_named_child_of_kind, named_children_iter, node_range, unwrap_parenthesized_expression,
};
use brokk_bifrost_rust::cfg::{is_tautology, is_unsatisfiable};
use brokk_bifrost_rust::lexical_scope::{rust_cfg_condition, rust_crate_cfg_condition};
use brokk_bifrost_rust::syntax::unwrap_attributes;
use std::collections::HashMap;
use tree_sitter::Node;

use brokk_bifrost_analysis::analyzer::i_analyzer::{
    RustFailurePatternName, RustStdVariant as RustResultVariant,
};

use crate::analyzer::rust::std_types::{RustProofAttempt, RustStdVariantProver, completed_proof};

pub use brokk_bifrost_analysis::analyzer::i_analyzer::RustFailureIdentities;
/// Prove the identity of every native failure-branch constructor in `file`.
/// The table carries the reuse verdict of its proofs.
///
/// The walk visits the whole file, including nested callables, so it covers
/// every constructor that [`rust_failure_handler_body_shapes`] selects for
/// any callable of the file.
pub fn rust_failure_handler_identities(
    workspace: &WorkspaceAnalyzer,
    file: &ProjectFile,
    syntax: &PreparedSyntaxTree,
) -> RustFailureIdentities {
    let mut constructors = Vec::new();
    let mut binding_candidates = Vec::new();
    let mut stack = vec![syntax.tree().root_node()];
    while let Some(node) = stack.pop() {
        if is_macro_container(node) {
            continue;
        }
        if let Some(constructor) = failure_constructor(syntax, node) {
            if node.kind() == "match_arm"
                && let Some(pattern) = node.child_by_field_name("pattern")
                && let Some(payload) = constructor.0.parent().and_then(err_payload)
                && pattern.child_by_field_name("condition").is_none()
            {
                collect_pattern_names(payload, &mut binding_candidates);
            }
            constructors.push(constructor);
        }
        let mut cursor = node.walk();
        stack.extend(node.named_children(&mut cursor));
    }
    if constructors.is_empty() {
        return RustFailureIdentities::default();
    }
    let analyzer = workspace.analyzer();
    let mut reuse = ReuseVerdict::Content;
    let prover = completed_proof(analyzer, None, || {
        RustStdVariantProver::new(analyzer, file, syntax.source())
    });
    let prover = match prover {
        RustProofAttempt::Complete(prover) => prover,
        RustProofAttempt::Incomplete { .. } => {
            // Every constructor's proof would stop the same way.
            analyzer.mark_execution_dependent();
            reuse = ReuseVerdict::ExecutionDependent(ExecutionCause::Other);
            None
        }
    };
    let proofs = constructors
        .into_iter()
        .map(|(constructor, variant)| {
            let identity = match &prover {
                Some(prover) => {
                    let proof = completed_proof(analyzer, None, || {
                        prover.variant(constructor.byte_range())
                    });
                    if matches!(&proof, RustProofAttempt::Incomplete { .. }) {
                        analyzer.mark_execution_dependent();
                        reuse.join_in(ReuseVerdict::ExecutionDependent(ExecutionCause::Other));
                    }
                    if proof.into_value() == Some(variant) {
                        HandlerIdentityProof::Exact
                    } else {
                        HandlerIdentityProof::Open
                    }
                }
                None => HandlerIdentityProof::Open,
            };
            (constructor.start_byte(), identity)
        })
        .collect();
    let mut pattern_index = brokk_bifrost_rust::lexical_scope::RustStrictPatternIndex::default();
    let pattern_names = binding_candidates
        .into_iter()
        .map(|name| {
            use brokk_bifrost_rust::lexical_scope::RustPatternName;
            let classified =
                match pattern_index.classify(syntax.tree().root_node(), syntax.source(), name) {
                    RustPatternName::Binding => RustFailurePatternName::Binding,
                    RustPatternName::ValueItem => RustFailurePatternName::ValueItem,
                    RustPatternName::Unknown => RustFailurePatternName::Unknown,
                };
            (name.start_byte(), classified)
        })
        .collect();
    RustFailureIdentities {
        proofs,
        pattern_names,
        reuse,
    }
}

/// Find Rust's native failure branches inside one callable.
///
/// Rust does not have a catch clause. A `Result::Err` match arm, an `if let
/// Err(..)` consequence, and the else branch paired with an `if let Ok(..)`
/// are the language-native failure branches covered by B6. The walk is
/// iterative and does not inspect nested callables: closures and async blocks
/// are separate callable seeds and are analyzed on their own. `identities`
/// comes from [`rust_failure_handler_identities`] over the same syntax.
pub fn rust_failure_handler_body_shapes(
    identities: &RustFailureIdentities,
    syntax: &PreparedSyntaxTree,
    callable: Range,
) -> Vec<NativeFailureBranch> {
    let Some(callable_node) = syntax
        .tree()
        .root_node()
        .named_descendant_for_byte_range(callable.start_byte, callable.end_byte)
        .filter(|node| {
            node.start_byte() == callable.start_byte && node.end_byte() == callable.end_byte
        })
    else {
        return Vec::new();
    };
    let Some(body) = callable_node.child_by_field_name("body") else {
        return Vec::new();
    };
    let source = syntax.source();
    let body_range = node_range(body);
    let mut stack = vec![body];
    let mut branches = Vec::new();
    let mut later_fallbacks = HashMap::new();
    while let Some(node) = stack.pop() {
        if node_range(node) != body_range && is_nested_callable(node) {
            continue;
        }
        // Macro token trees are not source-level Rust branches. Skipping the
        // whole container also prevents a match written inside a macro
        // definition from becoming a fact owned by the surrounding callable.
        if is_macro_container(node) {
            continue;
        }
        if node.kind() == "match_block" {
            collect_later_fallbacks(syntax, identities, node, &mut later_fallbacks);
        }
        if let Some((constructor, variant)) = failure_constructor(syntax, node) {
            let identity = *identities
                .proofs
                .get(&constructor.start_byte())
                .expect("the file walk proves every failure-branch constructor");
            if let Some(branch) = failure_branch(
                identities,
                node,
                source,
                variant,
                identity,
                &later_fallbacks,
            ) {
                branches.push(branch);
            }
        }
        let mut cursor = node.walk();
        let children = node.named_children(&mut cursor).collect::<Vec<_>>();
        stack.extend(children.into_iter().rev());
    }
    branches.sort_by_key(|branch: &NativeFailureBranch| branch.handler.start_byte);
    branches
}

/// The `Result` constructor of a native failure branch selected at `node`,
/// with the variant whose proof makes the branch exact: the `Err` pattern of
/// a match arm, or the `Err`/`Ok` pattern of an `if let` condition.
fn failure_constructor<'tree>(
    syntax: &PreparedSyntaxTree,
    node: Node<'tree>,
) -> Option<(Node<'tree>, RustResultVariant)> {
    let let_condition = match node.kind() {
        "match_arm" => false,
        "let_condition" => true,
        _ => return None,
    };
    if has_macro_ancestor(node) {
        return None;
    }
    if let_condition {
        node.parent()
            .filter(|parent| parent.kind() == "if_expression")?;
    }
    let constructor = match arm_constructor(node.child_by_field_name("pattern")?) {
        ArmConstructor::Constructor(node) => node,
        ArmConstructor::Unknown | ArmConstructor::Other => return None,
    };
    let variant = match constructor_name(syntax, constructor)? {
        "Err" => RustResultVariant::Err,
        "Ok" if let_condition => RustResultVariant::Ok,
        _ => return None,
    };
    Some((constructor, variant))
}

/// The failure branch selected at `node`, whose constructor names `variant`.
fn failure_branch(
    identities: &RustFailureIdentities,
    node: Node<'_>,
    source: &str,
    variant: RustResultVariant,
    identity: HandlerIdentityProof,
    later_fallbacks: &HashMap<usize, FailureSelection>,
) -> Option<NativeFailureBranch> {
    if node.kind() == "match_arm" {
        let shape = if has_syntax_recovery(node) {
            open_shape(
                HandlerBodyGap::SyntaxRecovery,
                node.child_by_field_name("value").map(node_range),
            )
        } else {
            handler_shape(node.child_by_field_name("value"), source)
        };
        return Some(NativeFailureBranch {
            handler: node_range(node),
            selection: match_arm_selection(identities, node, later_fallbacks),
            identity,
            shape,
        });
    }
    let owner = node
        .parent()
        .expect("a selected let condition has an if expression parent");
    let body = match variant {
        RustResultVariant::Err => owner.child_by_field_name("consequence"),
        RustResultVariant::Ok => alternative_body(owner),
        RustResultVariant::Some | RustResultVariant::None => {
            unreachable!("failure branches are Result variants")
        }
    };
    if identity == HandlerIdentityProof::Exact && body.is_none() {
        return None;
    }
    let shape = if has_syntax_recovery(node) {
        open_shape(HandlerBodyGap::SyntaxRecovery, body.map(node_range))
    } else {
        handler_shape(body, source)
    };
    Some(NativeFailureBranch {
        // Keep the selector as the stable handler anchor, matching the
        // source-level node that identifies this native failure branch. The
        // shape carries the selected consequence or alternative body.
        handler: node_range(node),
        selection: FailureSelection::Other,
        identity,
        shape,
    })
}

// These classifications are syntactic facts, not exhaustiveness proofs.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Refutability {
    Refutable,
    Irrefutable,
    Unknown,
}

fn match_arm_selection(
    identities: &RustFailureIdentities,
    arm: Node<'_>,
    later_fallbacks: &HashMap<usize, FailureSelection>,
) -> FailureSelection {
    let Some(pattern) = arm.child_by_field_name("pattern") else {
        return FailureSelection::Unknown;
    };
    if has_syntax_recovery(pattern) {
        return FailureSelection::Unknown;
    }
    let constructor = match arm_constructor(pattern) {
        ArmConstructor::Constructor(node) => node,
        ArmConstructor::Unknown => return FailureSelection::Unknown,
        ArmConstructor::Other => return FailureSelection::Other,
    };
    if pattern.child_by_field_name("condition").is_none() {
        let Some(payload) = constructor.parent().and_then(err_payload) else {
            return FailureSelection::Unknown;
        };
        match payload_selection(payload, identities) {
            Refutability::Irrefutable => return FailureSelection::Other,
            Refutability::Unknown => return FailureSelection::Unknown,
            Refutability::Refutable => {}
        }
    }
    later_fallbacks
        .get(&arm.start_byte())
        .copied()
        .unwrap_or(FailureSelection::Unknown)
}

// One reverse pass records the later-arm evidence for every arm of this match.
fn collect_later_fallbacks(
    syntax: &PreparedSyntaxTree,
    identities: &RustFailureIdentities,
    block: Node<'_>,
    later_fallbacks: &mut HashMap<usize, FailureSelection>,
) {
    let mut cursor = block.walk();
    let children = block.named_children(&mut cursor).collect::<Vec<_>>();
    let mut suffix = FailureSelection::Other;
    for later in children.into_iter().rev() {
        if later.is_extra() {
            continue;
        }
        if later.kind() == "match_arm" {
            later_fallbacks.insert(later.start_byte(), suffix);
        }
        let evidence = later_fallback(syntax, identities, later);
        suffix = match (suffix, evidence) {
            (FailureSelection::Narrowed, _) | (_, FailureSelection::Narrowed) => {
                FailureSelection::Narrowed
            }
            (FailureSelection::Unknown, _) | (_, FailureSelection::Unknown) => {
                FailureSelection::Unknown
            }
            _ => FailureSelection::Other,
        };
    }
}

fn later_fallback(
    syntax: &PreparedSyntaxTree,
    identities: &RustFailureIdentities,
    later: Node<'_>,
) -> FailureSelection {
    if has_syntax_recovery(later) {
        return FailureSelection::Unknown;
    }
    if later.kind() != "match_arm" {
        return FailureSelection::Other;
    }
    let mut cursor = later.walk();
    if later
        .named_children(&mut cursor)
        .any(|child| matches!(child.kind(), "attributes" | "attribute_item"))
    {
        return FailureSelection::Unknown;
    }
    let Some(pattern) = later.child_by_field_name("pattern") else {
        return FailureSelection::Unknown;
    };
    if pattern.child_by_field_name("condition").is_some() {
        return FailureSelection::Other;
    }
    let constructor = match arm_constructor(pattern) {
        ArmConstructor::Constructor(node) => node,
        ArmConstructor::Unknown => return FailureSelection::Unknown,
        ArmConstructor::Other => return FailureSelection::Other,
    };
    if constructor_name(syntax, constructor) != Some("Err") {
        return FailureSelection::Other;
    }
    // A fallback spelled `Err` counts only when it is proved to be
    // `Result::Err`; an alias such as `use Result::Ok as Err` must not
    // establish narrowing.
    if identities.proofs.get(&constructor.start_byte()) != Some(&HandlerIdentityProof::Exact) {
        return FailureSelection::Unknown;
    }
    match constructor
        .parent()
        .and_then(err_payload)
        .map(|p| payload_selection(p, identities))
    {
        Some(Refutability::Irrefutable) => FailureSelection::Narrowed,
        Some(Refutability::Refutable) => FailureSelection::Other,
        Some(Refutability::Unknown) | None => FailureSelection::Unknown,
    }
}

fn err_payload(tuple: Node<'_>) -> Option<Node<'_>> {
    if tuple.kind() != "tuple_struct_pattern" {
        return None;
    }
    let ty = tuple.child_by_field_name("type")?;
    let mut cursor = tuple.walk();
    let mut children = tuple.children(&mut cursor).filter(|child| {
        !child.is_extra() && *child != ty && (child.is_named() || child.kind() == "_")
    });
    let payload = children.next()?;
    if children.next().is_some() {
        return None;
    }
    Some(payload)
}

fn inner_pattern(pattern: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = pattern.walk();
    pattern
        .children(&mut cursor)
        .filter(|child| {
            !child.is_extra()
                && ((child.is_named() && child.kind() != "mutable_specifier")
                    || child.kind() == "_")
        })
        .last()
}

fn collect_pattern_names<'tree>(pattern: Node<'tree>, names: &mut Vec<Node<'tree>>) {
    let mut pending = vec![pattern];
    while let Some(pattern) = pending.pop() {
        match pattern.kind() {
            "identifier" => names.push(pattern),
            "captured_pattern" => {
                if let Some(inner) =
                    inner_pattern(pattern).filter(|inner| inner.kind() != "identifier")
                {
                    pending.push(inner);
                }
            }
            "ref_pattern" | "mut_pattern" | "reference_pattern" | "parenthesized_pattern" => {
                if let Some(inner) = inner_pattern(pattern) {
                    pending.push(inner);
                }
            }
            "tuple_pattern" | "or_pattern" => {
                let mut cursor = pattern.walk();
                pending.extend(pattern.children(&mut cursor).filter(|child| {
                    !child.is_extra() && (child.is_named() || child.kind() == "_")
                }));
            }
            _ => {}
        }
    }
}

fn payload_selection(pattern: Node<'_>, identities: &RustFailureIdentities) -> Refutability {
    if has_syntax_recovery(pattern) {
        return Refutability::Unknown;
    }
    enum Work<'tree> {
        Visit(Node<'tree>),
        Combine { count: usize, or: bool },
    }
    let mut pending = vec![Work::Visit(pattern)];
    let mut results = Vec::new();
    while let Some(work) = pending.pop() {
        match work {
            Work::Combine { count, or } => {
                let start = results.len() - count;
                let children = &results[start..];
                let decisive = if or {
                    Refutability::Irrefutable
                } else {
                    Refutability::Refutable
                };
                let result = if children.contains(&decisive) {
                    decisive
                } else if children.contains(&Refutability::Unknown) {
                    Refutability::Unknown
                } else if or {
                    Refutability::Refutable
                } else {
                    Refutability::Irrefutable
                };
                results.truncate(start);
                results.push(result);
            }
            Work::Visit(node) => match node.kind() {
                "_" | "remaining_field_pattern" => {
                    results.push(Refutability::Irrefutable);
                }
                "identifier" => {
                    results.push(match identities.pattern_names.get(&node.start_byte()) {
                        Some(RustFailurePatternName::Binding) => Refutability::Irrefutable,
                        Some(RustFailurePatternName::ValueItem) => Refutability::Refutable,
                        Some(RustFailurePatternName::Unknown) | None => Refutability::Unknown,
                    })
                }
                "captured_pattern" => match inner_pattern(node) {
                    Some(inner) if inner.kind() != "identifier" => pending.push(Work::Visit(inner)),
                    _ => results.push(Refutability::Unknown),
                },
                "ref_pattern" | "mut_pattern" | "reference_pattern" | "parenthesized_pattern" => {
                    match inner_pattern(node) {
                        Some(inner) => pending.push(Work::Visit(inner)),
                        None => results.push(Refutability::Unknown),
                    }
                }
                "tuple_pattern" | "or_pattern" => {
                    let mut cursor = node.walk();
                    let children = node
                        .children(&mut cursor)
                        .filter(|child| {
                            !child.is_extra() && (child.is_named() || child.kind() == "_")
                        })
                        .collect::<Vec<_>>();
                    if node.kind() == "or_pattern" && children.is_empty() {
                        results.push(Refutability::Unknown);
                        continue;
                    }
                    pending.push(Work::Combine {
                        count: children.len(),
                        or: node.kind() == "or_pattern",
                    });
                    pending.extend(children.into_iter().map(Work::Visit));
                }
                "tuple_struct_pattern"
                | "struct_pattern"
                | "scoped_identifier"
                | "scoped_type_identifier"
                | "range_pattern"
                | "slice_pattern" => results.push(Refutability::Refutable),
                kind if kind.ends_with("_literal") => results.push(Refutability::Refutable),
                _ => results.push(Refutability::Unknown),
            },
        }
    }
    assert_eq!(results.len(), 1, "pattern worklist yields one result");
    results[0]
}

fn is_nested_callable(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "function_item" | "function_signature_item" | "closure_expression" | "async_block"
    )
}

fn is_macro_container(node: Node<'_>) -> bool {
    matches!(
        node.kind(),
        "macro_invocation" | "macro_definition" | "token_tree"
    )
}

enum ArmConstructor<'tree> {
    Constructor(Node<'tree>),
    Unknown,
    Other,
}

// Descend arm-level wrappers, without confusing payload patterns with arms.
fn arm_constructor(pattern: Node<'_>) -> ArmConstructor<'_> {
    let mut current = pattern;
    loop {
        match current.kind() {
            "match_pattern" => {
                let mut cursor = current.walk();
                let inner = current
                    .children(&mut cursor)
                    .find(|child| !child.is_extra() && (child.is_named() || child.kind() == "_"));
                match inner {
                    Some(inner) => current = inner,
                    None => return ArmConstructor::Unknown,
                }
            }
            "captured_pattern"
            | "reference_pattern"
            | "ref_pattern"
            | "mut_pattern"
            | "parenthesized_pattern" => match inner_pattern(current) {
                Some(inner) => current = inner,
                None => return ArmConstructor::Unknown,
            },
            "tuple_struct_pattern" => {
                return match current.child_by_field_name("type") {
                    Some(ty) => ArmConstructor::Constructor(ty),
                    None => ArmConstructor::Unknown,
                };
            }
            "_" | "identifier" => return ArmConstructor::Other,
            _ => return ArmConstructor::Unknown,
        }
    }
}

fn constructor_name<'a>(syntax: &'a PreparedSyntaxTree, constructor: Node<'_>) -> Option<&'a str> {
    let name = match constructor.kind() {
        "scoped_identifier" | "scoped_type_identifier" => {
            constructor.child_by_field_name("name")?
        }
        _ => constructor,
    };
    syntax.source().get(name.byte_range())
}

fn alternative_body(if_expression: Node<'_>) -> Option<Node<'_>> {
    brokk_bifrost_core::analyzer::structural::adapter_helpers::if_alternative_body(if_expression)
}

fn handler_shape(body: Option<Node<'_>>, source: &str) -> HandlerBodyShape {
    let Some(body) = body else {
        return open_shape(HandlerBodyGap::MissingBody, None);
    };
    let range = node_range(body);
    if has_syntax_recovery(body) {
        return open_shape(HandlerBodyGap::SyntaxRecovery, Some(range));
    }
    HandlerBodyShape {
        state: if body.kind() == "block" {
            block_state(body, source)
        } else {
            match build_activation(&work_condition(body, source)) {
                Activation::CertainActive => HandlerBodyState::Nonempty,
                Activation::DecidedInactive => HandlerBodyState::Empty,
                Activation::Uncertain => HandlerBodyState::Open(HandlerBodyGap::UnprovenActivation),
            }
        },
        body: Some(range),
        try_body: None,
    }
}

/// Classify a handler block with the shared body rule, over the builds in which
/// each direct statement does work. The cfg of an enclosing item is not a
/// region here: it gates the handler, not the handler's work.
fn block_state(block: Node<'_>, source: &str) -> HandlerBodyState {
    let mut regions = Vec::new();
    let mut conditions = Vec::new();
    for statement in named_children_iter(block).filter(|child| !child.is_extra()) {
        let condition = work_condition(statement, source);
        regions.push(ConditionalRegion {
            range: statement.byte_range(),
            activation: build_activation(&condition),
            omitted: false,
        });
        conditions.push(condition);
    }
    // A statement that does no work is inactive in `regions` already.
    match classify_body(block, &ConditionalRegions::new(regions, source), |_| false) {
        BodyStateAnswer::Decided(BodyState::Code) => HandlerBodyState::Nonempty,
        BodyStateAnswer::Decided(_) => HandlerBodyState::Empty,
        BodyStateAnswer::Undecided => {
            // `#[cfg(a)] x(); #[cfg(not(a))] y();` does work in every build,
            // although neither statement alone does.
            let mut any = conditions
                .iter()
                .flat_map(RustCfgCondition::instructions)
                .collect::<Vec<_>>();
            any.push(RustCfgInstruction::Any(conditions.len()));
            if is_tautology(&RustCfgCondition::Expression(any.into_boxed_slice())) {
                HandlerBodyState::Nonempty
            } else {
                HandlerBodyState::Open(HandlerBodyGap::UnprovenActivation)
            }
        }
    }
}

/// Only a predicate that holds in every build, or in none, is decided, so the
/// answer depends on the file alone and not on the selected build.
fn build_activation(condition: &RustCfgCondition) -> Activation {
    if is_tautology(condition) {
        Activation::CertainActive
    } else if is_unsatisfiable(condition) {
        Activation::DecidedInactive
    } else {
        Activation::Uncertain
    }
}

/// The builds in which `statement` does work. `;` and `()` do none, and a
/// nested block does work when one of its statements does.
fn work_condition(statement: Node<'_>, source: &str) -> RustCfgCondition {
    enum Step<'tree> {
        Visit(Node<'tree>),
        Emit(RustCfgInstruction),
    }
    let mut pending = vec![Step::Visit(statement)];
    let mut program = Vec::new();
    while let Some(step) = pending.pop() {
        let statement = match step {
            Step::Visit(statement) => statement,
            Step::Emit(instruction) => {
                program.push(instruction);
                continue;
            }
        };
        let expression = match statement.kind() {
            "expression_statement" => first_child(statement).unwrap_or(statement),
            _ => statement,
        };
        let expression = unwrap_parenthesized_expression(unwrap_attributes(expression));
        let body = own_body(expression);
        // `#![cfg(a)]` at the start of the body gates the whole expression. The
        // crate reader takes any node's inner attributes.
        let condition = RustCfgCondition::conjunction([
            statement_cfg_condition(statement, source),
            rust_crate_cfg_condition(body, source),
        ]);
        match expression.kind() {
            "empty_statement" | "unit_expression" | "label" | "inner_attribute_item" => {
                program.push(RustCfgInstruction::Any(0));
            }
            "block" | "unsafe_block" => {
                program.extend(condition.instructions());
                pending.push(Step::Emit(RustCfgInstruction::All(2)));
                let statements = named_children_iter(body)
                    .filter(|child| !child.is_extra())
                    .collect::<Vec<_>>();
                pending.push(Step::Emit(RustCfgInstruction::Any(statements.len())));
                pending.extend(statements.into_iter().map(Step::Visit));
            }
            _ => program.extend(condition.instructions()),
        }
    }
    RustCfgCondition::Expression(program.into_boxed_slice())
}

/// The cfg written on one statement. The grammar puts the attributes of
/// `#[cfg(a)] x.y();` on the operand `x`, while rustc gates the whole
/// statement, so follow the leading edge to the attribute wrapper.
fn statement_cfg_condition(statement: Node<'_>, source: &str) -> RustCfgCondition {
    let mut leading = statement;
    while unwrap_attributes(leading) == leading {
        let Some(child) = first_child(leading) else {
            return RustCfgCondition::Always;
        };
        leading = child;
    }
    rust_cfg_condition(leading, source)
}

/// The node whose inner attributes belong to `expression`. Loops, `match`,
/// `const { .. }` and items name it `body`; the grammar gives the block of these
/// four kinds no field name.
fn own_body(expression: Node<'_>) -> Node<'_> {
    match expression.kind() {
        "async_block" | "gen_block" | "try_block" | "unsafe_block" => {
            first_named_child_of_kind(expression, "block")
        }
        _ => expression.child_by_field_name("body"),
    }
    .unwrap_or(expression)
}

/// The first child that is not a comment.
fn first_child(node: Node<'_>) -> Option<Node<'_>> {
    let mut cursor = node.walk();
    node.children(&mut cursor).find(|child| !child.is_extra())
}

fn open_shape(gap: HandlerBodyGap, body: Option<Range>) -> HandlerBodyShape {
    HandlerBodyShape {
        state: HandlerBodyState::Open(gap),
        body,
        try_body: None,
    }
}

fn has_syntax_recovery(node: Node<'_>) -> bool {
    if node.has_error() {
        return true;
    }
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if parent.is_error() {
            return true;
        }
        ancestor = parent.parent();
    }
    false
}

fn has_macro_ancestor(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(parent) = ancestor {
        if matches!(
            parent.kind(),
            "macro_invocation" | "macro_definition" | "token_tree"
        ) {
            return true;
        }
        ancestor = parent.parent();
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::rust::RustAnalyzer;
    use crate::analyzer::rust::native_points::{
        reset_rust_definition_operation_open_count_for_test,
        rust_definition_operation_open_count_for_test,
    };
    use brokk_bifrost_analysis::analyzer::i_analyzer::AnalyzerQueryScope;
    use brokk_bifrost_analysis::analyzer::resolve_analyzer;
    use brokk_bifrost_core::analyzer::model::Language;
    use brokk_bifrost_core::analyzer::query_token::QueryScope;
    use brokk_bifrost_test_macros::hardwon;

    #[test]
    #[hardwon("#16103: the standard prelude proof accepted Err with no_implicit_prelude")]
    fn std_variant_and_return_type_boundaries() {
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            RustStdReturnType as T, RustStdVariant as V, RustStdVariantAnswer as A,
            RustStdVariantRequest as R,
        };
        let rows = [
            (
                "bare Ok",
                "fn probe() { let _ = Ok(1); }",
                "Ok",
                A::ConstructorName(Some(V::Ok)),
                false,
            ),
            (
                "commented argument",
                "fn probe(v: u8) { let _ = Ok(/* comment */ v); }",
                "Ok",
                A::ConstructorName(Some(V::Ok)),
                false,
            ),
            (
                "line commented argument",
                "fn probe(v: u8) { let _ = Ok(// comment\n v); }",
                "Ok",
                A::ConstructorName(Some(V::Ok)),
                false,
            ),
            (
                "comment without argument",
                "fn probe() { let _ = Ok(/* comment */); }",
                "Ok",
                A::ConstructorName(None),
                false,
            ),
            (
                "comment with two arguments",
                "fn probe(v: u8) { let _ = Ok(/* comment */ v, v); }",
                "Ok",
                A::ConstructorName(None),
                false,
            ),
            (
                "turbofish",
                "fn probe() { let _ = Ok::<u8, u8>(1); }",
                "Ok::<u8, u8>",
                A::ConstructorName(Some(V::Ok)),
                false,
            ),
            (
                "some",
                "fn probe() { let _ = Some(1); }",
                "Some",
                A::ConstructorName(Some(V::Some)),
                false,
            ),
            (
                "none",
                "fn probe() { let _ = None; }",
                "None",
                A::ConstructorName(Some(V::None)),
                false,
            ),
            (
                "none call",
                "fn probe() { let _ = None(); }",
                "None",
                A::ConstructorName(None),
                false,
            ),
            (
                "option some",
                "fn probe() { let _ = Option::Some(1); }",
                "Option::Some",
                A::ConstructorName(Some(V::Some)),
                false,
            ),
            (
                "option terminal",
                "fn probe() { let _ = Option::Some(1); }",
                "Some",
                A::ConstructorName(Some(V::Some)),
                false,
            ),
            (
                "custom terminal",
                "enum Custom { Err(u8) } fn probe() { let _ = Custom::Err(1); }",
                "Err",
                A::ConstructorName(None),
                false,
            ),
            (
                "option none",
                "fn probe() { let _ = Option::None; }",
                "Option::None",
                A::ConstructorName(Some(V::None)),
                false,
            ),
            (
                "result err",
                "fn probe() { let _ = Result::Err(1); }",
                "Result::Err",
                A::ConstructorName(Some(V::Err)),
                false,
            ),
            (
                "qualified result",
                "fn probe() { let _ = std::result::Result::Err(1); }",
                "std::result::Result::Err",
                A::ConstructorName(None),
                false,
            ),
            (
                "glob none",
                "enum Kind { None } use Kind::*; fn probe(x: ()) { match x { None => () } }",
                "None =>",
                A::ConstructorName(None),
                false,
            ),
            (
                "glob ok",
                "enum Kind { Ok(u8) } use Kind::*; fn probe(x: ()) { match x { Ok(_) => () } }",
                "Ok(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "glob err",
                "enum Kind { Err(u8) } use Kind::*; fn probe(x: ()) { match x { Err(_) => () } }",
                "Err(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "glob function",
                "mod m { pub fn Err(_: u8) {} } use m::*; fn probe(x: ()) { match x { Err(_) => () } }",
                "Err(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "macro function",
                "mod m { macro_rules! make { () => { pub fn Err(_: u8) {} } } make!(); } use m::*; fn probe(x: ()) { match x { Err(_) => () } }",
                "Err(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "macro enum glob",
                "macro_rules! m { () => { enum Kind { Err(u8) } } } m!(); use Kind::*; fn probe(x: ()) { match x { Err(_) => () } }",
                "Err(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "no prelude",
                "#![no_implicit_prelude] fn probe(x: ()) { match x { Err(_) => () } }",
                "Err(_)",
                A::ConstructorName(None),
                false,
            ),
            (
                "result type",
                "fn probe() -> Result<u8, u8> { loop {} }",
                "Result<u8, u8>",
                A::ReturnType(T::StdResult),
                true,
            ),
            (
                "option type",
                "fn probe() -> Option<u8> { loop {} }",
                "Option<u8>",
                A::ReturnType(T::StdOption),
                true,
            ),
            (
                "borrowed option",
                "fn probe() -> &Option<u8> { loop {} }",
                "&Option<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "borrowed result",
                "fn probe() -> &Result<u8, u8> { loop {} }",
                "&Result<u8, u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "pointer option",
                "fn probe() -> *const Option<u8> { loop {} }",
                "*const Option<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "array result",
                "fn probe() -> [Result<u8, u8>; 1] { loop {} }",
                "[Result<u8, u8>; 1]",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "tuple option",
                "fn probe() -> (Option<u8>,) { loop {} }",
                "(Option<u8>,)",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "alias type",
                "type Result<T> = Option<T>; fn probe() -> Result<u8> { loop {} }",
                "Result<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "struct type",
                "struct Thing; fn probe() -> Thing { loop {} }",
                "-> Thing",
                A::ReturnType(T::NonAliasNominal),
                true,
            ),
            (
                "self type",
                "struct Thing; impl Thing { fn probe() -> Self { loop {} } }",
                "Self",
                A::ReturnType(T::NonAliasNominal),
                true,
            ),
            (
                "nested self",
                "struct Thing; impl Thing { fn outer() { fn inner() -> Self { loop {} } } }",
                "Self",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "result alias",
                "type Fallible<T> = Result<T, u8>; fn probe() -> Fallible<u8> { loop {} }",
                "Fallible<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "option alias",
                "type Maybe<T> = Option<T>; fn probe() -> Maybe<u8> { loop {} }",
                "Maybe<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "two aliases",
                "type First<T> = Result<T, u8>; type Second<T> = First<T>; fn probe() -> Second<u8> { loop {} }",
                "Second<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "local result",
                "struct Result; fn probe() -> Result { loop {} }",
                "-> Result",
                A::ReturnType(T::NonAliasNominal),
                true,
            ),
            (
                "qualified std result",
                "fn probe() -> std::result::Result<u8, u8> { loop {} }",
                "std::result::Result<u8, u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "qualified core result",
                "fn probe() -> core::result::Result<u8, u8> { loop {} }",
                "core::result::Result<u8, u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "io alias",
                "use std::io; fn probe() -> io::Result<u8> { loop {} }",
                "io::Result<u8>",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "fmt alias",
                "use core::fmt; fn probe() -> fmt::Result { loop {} }",
                "fmt::Result",
                A::ReturnType(T::Unknown),
                true,
            ),
            (
                "cfg alias",
                "#[cfg(feature = \"maybe\")] type X = Result<u8, u8>; fn probe() -> X { loop {} }",
                "-> X",
                A::ReturnType(T::Unknown),
                true,
            ),
        ];
        let mut failures = Vec::new();
        for (label, source, needle, expected, type_request) in rows {
            let fixture =
                crate::analyzer::rust::test_support::ready_analyzer_fixture(&[("lib.rs", source)]);
            let analyzer = fixture.analyzer().analyzer();
            let file = ProjectFile::new(fixture.project_root(), "lib.rs");
            let scope = AnalyzerQueryScope::new(analyzer);
            let syntax = resolve_analyzer::<RustAnalyzer>(analyzer)
                .unwrap()
                .prepared_syntax(scope.token(), &file)
                .unwrap();
            let start =
                source.rfind(needle).unwrap() + if needle.starts_with("-> ") { 3 } else { 0 };
            let len = match needle {
                "None =>" => 4,
                "Ok(_)" => 2,
                "Err(_)" => 3,
                "-> Thing" => 5,
                "-> Result" => 6,
                "-> X" => 1,
                _ => needle.len(),
            };
            let range = start..start + len;
            let request = if type_request {
                R::ReturnType(range)
            } else {
                R::ConstructorName(range)
            };
            let answer = analyzer
                .rust_std_variant_identities(
                    analyzer,
                    &file,
                    &syntax,
                    source,
                    &[request],
                    scope.token(),
                )
                .unwrap();
            if answer != [expected.clone()] {
                failures.push((label, expected, answer));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon("#16103: out-of-line modules inherited disabled preludes but Err proved standard")]
    fn std_variant_respects_out_of_line_preludes() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            RustStdVariantAnswer as A, RustStdVariantRequest as R,
        };
        let child = "pub fn probe(x: ()) { match x { Err(_) => () } }";
        let mut failures = Vec::new();
        for (label, root, middle, child_path, expected) in [
            (
                "module attribute",
                "#[no_implicit_prelude] mod child;",
                "",
                "src/child.rs",
                None,
            ),
            (
                "crate attribute",
                "#![no_implicit_prelude] mod child;",
                "",
                "src/child.rs",
                None,
            ),
            (
                "doc mentions disabling names",
                "#[doc = \"no_implicit_prelude and no_core are mentioned\"] mod child;",
                "",
                "src/child.rs",
                Some(brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant::Err),
            ),
            (
                "cfg_attr disables prelude",
                "#[cfg_attr(feature = \"special\", no_implicit_prelude)] mod child;",
                "",
                "src/child.rs",
                None,
            ),
            (
                "cfg_attr doc mentions disabling names",
                "#[cfg_attr(all(), doc = \"no_implicit_prelude and no_core\")] mod child;",
                "",
                "src/child.rs",
                Some(brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant::Err),
            ),
            (
                "enabled child",
                "mod child;",
                "",
                "src/child.rs",
                Some(brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant::Err),
            ),
            (
                "nested disabled",
                "#[no_implicit_prelude] mod middle;",
                "mod child;",
                "src/middle/child.rs",
                None,
            ),
            (
                "nested enabled",
                "mod middle;",
                "mod child;",
                "src/middle/child.rs",
                Some(brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariant::Err),
            ),
            ("detached", "", "", "src/child.rs", None),
            ("detached disabled", "", "", "src/child.rs", None),
            ("detached nested lib", "", "", "src/unmounted/lib.rs", None),
            (
                "inline disabled",
                "#[no_implicit_prelude] mod wrapper { mod child; }",
                "",
                "src/wrapper/child.rs",
                None,
            ),
            ("mixed roots", "mod child;", "", "src/child.rs", None),
            (
                "unresolved module",
                "declare_unknown!();",
                "",
                "src/child.rs",
                None,
            ),
            (
                "path attribute disabled",
                "#[no_implicit_prelude] #[path = \"alternate.rs\"] mod child;",
                "",
                "src/alternate.rs",
                None,
            ),
        ] {
            let child = if label == "detached disabled" {
                "#![no_implicit_prelude] pub fn probe(x: ()) { match x { Err(_) => () } }"
            } else {
                child
            };
            let mut files = vec![
                (
                    "Cargo.toml",
                    "[package]\nname=\"p\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
                ),
                ("src/lib.rs", root),
                ("src/middle.rs", middle),
                (child_path, child),
            ];
            if label == "mixed roots" {
                files.push((
                    "src/main.rs",
                    "#![no_implicit_prelude] mod child; fn main() {}",
                ));
            }
            let (temp, _) = project(&files);
            let (workspace, _) = certified_analyzer(temp.path());
            let analyzer = workspace.analyzer();
            let file = ProjectFile::new(analyzer.project().root(), child_path);
            let scope = AnalyzerQueryScope::new(analyzer);
            let syntax = resolve_analyzer::<RustAnalyzer>(analyzer)
                .unwrap()
                .prepared_syntax(scope.token(), &file)
                .unwrap();
            let start = child.find("Err(_)").unwrap();
            let answer = analyzer
                .rust_std_variant_identities(
                    analyzer,
                    &file,
                    &syntax,
                    child,
                    &[R::ConstructorName(start..start + 3)],
                    scope.token(),
                )
                .unwrap();
            if answer != [A::ConstructorName(expected)] {
                failures.push((label, expected, answer));
            }
        }
        assert!(failures.is_empty(), "{failures:#?}");
    }

    #[test]
    #[hardwon(
        "#16103: the route-only prelude ownership proof certified a module whose other possible parent was unavailable"
    )]
    fn std_variant_is_unknown_when_a_possible_parent_is_unavailable() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            RustStdVariant as V, RustStdVariantAnswer as A, RustStdVariantRequest as R,
        };
        let child = "pub fn probe() { let _ = Some(1); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname=\"p\"\nversion=\"0.1.0\"\nedition=\"2021\"\n",
            ),
            ("src/lib.rs", "mod branch;"),
            ("src/branch/mod.rs", "mod child;"),
            ("src/branch/child.rs", child),
        ]);
        let (workspace, _) = certified_analyzer(temp.path());
        let analyzer = workspace.analyzer();
        let rust = resolve_analyzer::<RustAnalyzer>(analyzer).unwrap();
        let file = ProjectFile::new(analyzer.project().root(), "src/branch/child.rs");
        let parent = ProjectFile::new(analyzer.project().root(), "src/branch/mod.rs");
        let start = child.find("Some").unwrap();
        let ask = || {
            let scope = AnalyzerQueryScope::new(analyzer);
            let syntax = rust.prepared_syntax(scope.token(), &file).unwrap();
            analyzer
                .rust_std_variant_identities(
                    analyzer,
                    &file,
                    &syntax,
                    child,
                    &[R::ConstructorName(start..start + 4)],
                    scope.token(),
                )
                .unwrap()
        };
        assert_eq!(ask(), [A::ConstructorName(Some(V::Some))]);
        // The route index still lists every declaration it knows, but the
        // membership of this other possible parent is now unknown, so a
        // `#[no_implicit_prelude] mod child;` there cannot be excluded.
        rust.inner.remove_live_source_mount_for_test(&parent);
        assert_eq!(ask(), [A::ConstructorName(None)]);
    }

    /// The answer to a `Some` constructor request in `child`, through the
    /// analyzer of `workspace` and the given source text.
    fn some_answer(
        workspace: &brokk_bifrost_analysis::analyzer::workspace::WorkspaceAnalyzer,
        file: &ProjectFile,
        text: &str,
    ) -> Vec<brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariantAnswer> {
        use brokk_bifrost_analysis::analyzer::i_analyzer::RustStdVariantRequest as R;
        let analyzer = workspace.analyzer();
        let scope = AnalyzerQueryScope::new(analyzer);
        let syntax = resolve_analyzer::<RustAnalyzer>(analyzer)
            .unwrap()
            .prepared_syntax(scope.token(), file)
            .unwrap();
        let start = text.find("Some").unwrap();
        analyzer
            .rust_std_variant_identities(
                analyzer,
                file,
                &syntax,
                text,
                &[R::ConstructorName(start..start + 4)],
                scope.token(),
            )
            .unwrap()
    }

    #[test]
    #[hardwon(
        "#16103: the certified owner walk refused a topology-keeping body edit, so incremental and published runs disagreed"
    )]
    fn std_variant_answer_is_the_same_under_a_body_only_edit() {
        use super::super::test_support::certified_analyzer;
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            RustStdVariant as V, RustStdVariantAnswer as A,
        };
        let child = "pub fn probe() { let _ = Some(1); }";
        let edited = "pub fn probe() { let _ = Some(1); let _unused = 0; }";
        let fixture = crate::inline_project::InlineTestProject::with_language(Language::Rust)
            .file(
                "Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            )
            .file("src/lib.rs", "mod child;")
            .file("src/child.rs", child)
            .build();
        let (workspace, _) = certified_analyzer(fixture.root());
        let file = fixture.file("src/child.rs");
        let published = some_answer(&workspace, &file, child);
        assert_eq!(published, [A::ConstructorName(Some(V::Some))]);
        file.write(edited).unwrap();
        let updated = workspace.update_all();
        crate::analyzer::rust::test_support::prepare_rust_workspace_for_test(&updated);
        assert_eq!(some_answer(&updated, &file, edited), published);
    }

    #[test]
    #[hardwon(
        "#16103: the certified owner walk refused a possible parent that exists only as a detached file"
    )]
    fn std_variant_answer_does_not_depend_on_the_walk_for_a_detached_possible_parent() {
        use super::super::test_support::{certified_analyzer, project};
        use brokk_bifrost_analysis::analyzer::i_analyzer::{
            RustStdVariant as V, RustStdVariantAnswer as A,
        };
        let child = "pub fn probe() { let _ = Some(1); }";
        let (temp, _) = project(&[
            (
                "Cargo.toml",
                "[package]\nname='p'\nversion='0.1.0'\nedition='2021'\n",
            ),
            ("src/lib.rs", "mod child;"),
            ("src/child.rs", child),
            // Reachable from no target, but named like a parent of child.rs.
            ("src/mod.rs", "pub fn unrelated() {}"),
        ]);
        let (workspace, _) = certified_analyzer(temp.path());
        let file = ProjectFile::new(workspace.analyzer().project().root(), "src/child.rs");
        assert_eq!(
            some_answer(&workspace, &file, child),
            [A::ConstructorName(Some(V::Some))]
        );
    }

    #[hardwon("#8853: each Result constructor opened its own selected resolution operation")]
    #[test]
    fn one_operation_proves_every_constructor_of_a_file() {
        let source = r#"
pub fn matched(r: Result<u8, u8>) { match r { Ok(_) => {} Err(_) => {} } }
pub fn guarded(r: Result<u8, u8>) { if let Err(_) = r {} }
pub fn otherwise(r: Result<u8, u8>) { if let Ok(_) = r { drop(1) } else {} }
mod other { pub struct Err(pub u8); }
mod inner {
    use super::other::Err;
    pub fn shadowed(r: Result<u8, u8>) { match r { Ok(_) => {} Err(_) => {} } }
}
"#;
        let fixture =
            crate::analyzer::rust::test_support::ready_analyzer_fixture(&[("lib.rs", source)]);
        let workspace = fixture.analyzer();
        let file = ProjectFile::new(fixture.project_root(), "lib.rs");
        let syntax = {
            let scope = AnalyzerQueryScope::new(workspace.analyzer());
            resolve_analyzer::<RustAnalyzer>(workspace.analyzer())
                .expect("Rust analyzer")
                .prepared_syntax(scope.token(), &file)
                .expect("prepared Rust syntax")
        };
        reset_rust_definition_operation_open_count_for_test();
        let identities = rust_failure_handler_identities(workspace, &file, &syntax);
        assert_eq!(rust_definition_operation_open_count_for_test(), 1);

        let mut callables = Vec::new();
        let mut stack = vec![syntax.tree().root_node()];
        while let Some(node) = stack.pop() {
            if node.kind() == "function_item" {
                let name = node.child_by_field_name("name").expect("function name");
                callables.push((&source[name.byte_range()], node_range(node)));
            }
            let mut cursor = node.walk();
            stack.extend(node.named_children(&mut cursor));
        }
        callables.sort_by_key(|(_, range)| range.start_byte);
        let found = callables
            .into_iter()
            .map(|(name, range)| {
                let branches = rust_failure_handler_body_shapes(&identities, &syntax, range)
                    .into_iter()
                    .map(|branch| (branch.identity, branch.shape.state))
                    .collect::<Vec<_>>();
                (name, branches)
            })
            .collect::<Vec<_>>();
        let exact_empty = vec![(HandlerIdentityProof::Exact, HandlerBodyState::Empty)];
        assert_eq!(
            found,
            vec![
                ("matched", exact_empty.clone()),
                ("guarded", exact_empty.clone()),
                ("otherwise", exact_empty),
                (
                    "shadowed",
                    vec![(HandlerIdentityProof::Open, HandlerBodyState::Empty)]
                ),
            ]
        );
    }
}
