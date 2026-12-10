//! Structural identity of two parsed subtrees, with explicit open reasons.
use super::lexical_environment::{
    BindingOfOutcome, EnvironmentFileResult, WILDCARD_IMPORT_NAME, binding_of,
    binding_of_with_ancestry,
};
use super::occurrences::Namespace;
use super::resolution::BindingKind;
use crate::analyzer::languages::{LanguageSupport, language_support_for_hook};
use crate::analyzer::{CodeUnit, CodeUnitType};
use crate::analyzer::{Language, Range};
use brokk_bifrost_core::analyzer::tree_walk::has_child_of_kind as has_direct_token;
use std::collections::{HashMap, HashSet};
use tree_sitter::Node;

pub const MAX_COMPARISON_TREE_NODES: usize = 4096;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityOpenReason {
    SyntaxRecovery,
    MissingField,
    LexicalBindingUnavailable,
    NonLocalReference,
    ComparisonBudget,
    MemberResolutionUnavailable,
    AmbiguousMember,
    DeferredBody,
    OptionalSyntax,
    UnprovenActivation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityVerdict {
    Identical,
    Distinct,
    Open(IdentityOpenReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReceiverLookupPolicy {
    ProofRequired,
    ReceiverOnly,
    CSharpUsings,
    KotlinExtensions,
    ScalaImportsImplicits,
    RustUsesTraits,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CurrentObjectOwner {
    NamedSelfType,
    Other,
}

pub trait IdentityBudget {
    fn step(&mut self) -> Result<(), IdentityOpenReason>;
    fn visit(
        &mut self,
        node: Node<'_>,
        visited: &mut usize,
        pending: usize,
    ) -> Result<(), IdentityOpenReason>;
    fn charge_comparison(&mut self) -> Result<(), IdentityOpenReason>;
    fn exhausted(&self) -> bool;
}

/// The bounded work allowance for one on-demand structural comparison.
pub struct StandardIdentityBudget {
    remaining: usize,
}

impl StandardIdentityBudget {
    pub fn standard() -> Self {
        Self {
            remaining: 120 * 2 * MAX_COMPARISON_TREE_NODES,
        }
    }
}

impl IdentityBudget for StandardIdentityBudget {
    fn step(&mut self) -> Result<(), IdentityOpenReason> {
        self.remaining = self
            .remaining
            .checked_sub(1)
            .ok_or(IdentityOpenReason::ComparisonBudget)?;
        Ok(())
    }

    fn visit(
        &mut self,
        node: Node<'_>,
        visited: &mut usize,
        pending: usize,
    ) -> Result<(), IdentityOpenReason> {
        self.step()?;
        *visited += 1;
        if *visited > MAX_COMPARISON_TREE_NODES
            || node.child_count() > MAX_COMPARISON_TREE_NODES
            || pending.saturating_add(node.child_count()) > MAX_COMPARISON_TREE_NODES
        {
            self.remaining = 0;
            return Err(IdentityOpenReason::ComparisonBudget);
        }
        Ok(())
    }

    fn charge_comparison(&mut self) -> Result<(), IdentityOpenReason> {
        self.step()
    }

    fn exhausted(&self) -> bool {
        self.remaining == 0
    }
}

pub trait IdentityProofs {
    fn target_at(&self, node: Node<'_>) -> Result<&CodeUnit, IdentityOpenReason>;
    fn same_storage_field(&self, left: Node<'_>, right: Node<'_>) -> bool;
    fn has_storage_field(&self, node: Node<'_>) -> bool;
    fn has_collection_gap(&self) -> bool;
    fn has_site(&self, node: Node<'_>) -> bool;
}

pub struct ComparisonContext<'a, P: IdentityProofs> {
    pub language: Language,
    pub owner_region: Range,
    pub source: &'a str,
    pub env: &'a EnvironmentFileResult,
    pub members: &'a P,
    pub enclosing_binders: &'a [&'a str],
}

fn allows_implicit_current_object_member(language: Language) -> bool {
    matches!(
        language,
        Language::Java
            | Language::CSharp
            | Language::Kotlin
            | Language::Scala
            | Language::Cpp
            | Language::Ruby
    )
}

fn bare_name_resolves_to_current_member(language: Language) -> bool {
    matches!(language, Language::Java | Language::Ruby)
}

fn implicit_member_identifier_kind(language: Language) -> Option<&'static str> {
    match language {
        Language::Kotlin => Some("simple_identifier"),
        Language::Java | Language::CSharp | Language::Scala | Language::Cpp | Language::Ruby => {
            Some("identifier")
        }
        _ => None,
    }
}

fn transparent_wrapper_child<'tree>(node: Node<'tree>, kinds: &[&str]) -> Option<Node<'tree>> {
    (kinds.contains(&node.kind()) && node.named_child_count() == 1)
        .then(|| node.named_child(0))
        .flatten()
}

/// Peel a direct identity wrapper. The outer `None` signals the scan limit;
/// `Some(None)` means the child is not a peelable wrapper.
pub fn wrapper_content<'tree>(
    child: Option<Node<'tree>>,
    kinds: &[&str],
) -> Option<Option<Node<'tree>>> {
    let Some(child) = child else {
        return Some(None);
    };
    let Some(mut node) = transparent_wrapper_child(child, kinds) else {
        return Some(None);
    };
    for _ in 1..MAX_COMPARISON_TREE_NODES {
        let Some(inner) = transparent_wrapper_child(node, kinds) else {
            return Some(Some(node));
        };
        node = inner;
    }
    if transparent_wrapper_child(node, kinds).is_some() {
        None
    } else {
        Some(Some(node))
    }
}

fn receiver_member_parts(node: Node<'_>, language: Language) -> Option<(Node<'_>, Node<'_>)> {
    let (kind, receiver_field, member_field) = match language {
        Language::Java => ("field_access", "object", "field"),
        Language::CSharp => ("member_access_expression", "expression", "name"),
        Language::Python => ("attribute", "object", "attribute"),
        Language::JavaScript | Language::TypeScript => ("member_expression", "object", "property"),
        Language::Go => ("selector_expression", "operand", "field"),
        Language::Kotlin => ("navigation_expression", "", ""),
        Language::Scala => ("field_expression", "value", "field"),
        Language::Rust => ("field_expression", "value", "field"),
        _ => return None,
    };
    if node.kind() != kind {
        return None;
    }
    if language == Language::Kotlin {
        return Some((node.named_child(0)?, node.named_child(1)?.named_child(0)?));
    }
    Some((
        node.child_by_field_name(receiver_field)?,
        node.child_by_field_name(member_field)?,
    ))
}

fn type_qualified_receiver<P: IdentityProofs>(
    receiver: Node<'_>,
    source: &str,
    env: &EnvironmentFileResult,
    members: &P,
) -> bool {
    if receiver.kind() == "type_identifier" {
        return true;
    }
    if members
        .target_at(receiver)
        .is_ok_and(|target| target.kind() == CodeUnitType::Class)
    {
        return true;
    }
    source.get(receiver.byte_range()).is_some_and(|name| {
        matches!(
            binding_of(env, name, receiver.start_byte(), Some(Namespace::Type)),
            BindingOfOutcome::Reached(_) | BindingOfOutcome::Shadowed { .. }
        )
    })
}

fn nearest_current_object_owner<'tree, B: IdentityBudget>(
    site: Node<'tree>,
    language: Language,
    budget: &mut B,
) -> Result<Option<(Node<'tree>, CurrentObjectOwner)>, IdentityOpenReason> {
    let support = language_support_for_hook(language, "structural_identity_owner");
    let mut ancestor = site.parent();
    while let Some(node) = ancestor {
        budget.step()?;
        if let Some(owner) = support.and_then(|hook| hook.identity_current_object_owner(node)) {
            return Ok(Some((node, owner)));
        }
        ancestor = node.parent();
    }
    Ok(None)
}

fn qualifier_is_enclosing_type<P: IdentityProofs, B: IdentityBudget>(
    qualifier: Node<'_>,
    site: Node<'_>,
    language: Language,
    source: &str,
    env: &EnvironmentFileResult,
    members: &P,
    budget: &mut B,
) -> Result<bool, IdentityOpenReason> {
    let simple_name = match qualifier.kind() {
        "identifier" | "type_identifier" | "simple_identifier" => qualifier,
        "generic_name" => match qualifier.named_child(0) {
            Some(name) if name.kind() == "identifier" => name,
            _ => return Ok(false),
        },
        _ => return Ok(false),
    };
    let Some((owner, CurrentObjectOwner::NamedSelfType)) =
        nearest_current_object_owner(site, language, budget)?
    else {
        return Ok(false);
    };
    let Some(owner_name) = owner.child_by_field_name("name") else {
        return Ok(false);
    };
    let Some(spelling) = source.get(simple_name.byte_range()) else {
        return Ok(false);
    };
    if source.get(owner_name.byte_range()) != Some(spelling) {
        return Ok(false);
    }
    let exact_target = members.target_at(qualifier).is_ok_and(|target| {
        target.kind() == CodeUnitType::Class
            && target.source() == &env.scopes[0].file
            && target.terminal_name() == spelling
    });
    // In Java and C#, the unique immediately enclosing declaration binds its
    // own simple type name inside the body. The lexical environment records
    // type parameters, not the enclosing class declaration itself.
    let lexical_self_type = matches!(language, Language::Java | Language::CSharp)
        || (language == Language::Scala && owner.kind() == "object_definition")
        || (language == Language::Kotlin && owner.kind() == "object_declaration");
    if !exact_target && !lexical_self_type {
        return Ok(false);
    }

    let parameters = (0..owner.named_child_count())
        .filter_map(|i| owner.named_child(i))
        .find(|child| matches!(child.kind(), "type_parameter_list" | "type_parameters"));
    match parameters {
        None => {
            if qualifier != simple_name {
                return Ok(false);
            }
        }
        Some(parameters) => {
            let Some(arguments) = (0..qualifier.named_child_count())
                .filter_map(|i| qualifier.named_child(i))
                .find(|child| matches!(child.kind(), "type_argument_list" | "type_arguments"))
            else {
                return Ok(false);
            };
            if parameters.named_child_count() != arguments.named_child_count() {
                return Ok(false);
            }
            for i in 0..parameters.named_child_count() {
                budget.step()?;
                let Some(parameter) = parameters.named_child(i) else {
                    return Ok(false);
                };
                let Some(argument) = arguments.named_child(i) else {
                    return Ok(false);
                };
                let parameter_name = parameter
                    .child_by_field_name("name")
                    .or_else(|| parameter.named_child(0))
                    .unwrap_or(parameter);
                if source.get(parameter_name.byte_range()) != source.get(argument.byte_range()) {
                    return Ok(false);
                }
            }
        }
    }

    // A source file may contain different nested or namespace-qualified types
    // with the same simple name. Uniqueness in this file ties the exact target
    // proof to this parsed declaration without guessing an owner from spelling.
    let mut root = owner;
    while let Some(parent) = root.parent() {
        budget.step()?;
        root = parent;
    }
    let mut pending = vec![root];
    let mut matching_declarations = 0;
    while let Some(node) = pending.pop() {
        budget.step()?;
        if node.kind() == owner.kind()
            && node
                .child_by_field_name("name")
                .and_then(|name| source.get(name.byte_range()))
                == Some(spelling)
        {
            matching_declarations += 1;
            if matching_declarations > 1 {
                return Ok(false);
            }
        }
        for i in 0..node.named_child_count() {
            if let Some(child) = node.named_child(i) {
                pending.push(child);
            }
        }
    }
    Ok(matching_declarations == 1)
}

fn lookup_introducing_declaration(node: Node<'_>, policy: ReceiverLookupPolicy) -> bool {
    match policy {
        ReceiverLookupPolicy::CSharpUsings => node.kind() == "using_directive",
        ReceiverLookupPolicy::KotlinExtensions => {
            matches!(node.kind(), "function_declaration" | "property_declaration")
                && (node.child_by_field_name("receiver").is_some()
                    || (0..node.named_child_count()).any(|i| {
                        node.named_child(i)
                            .is_some_and(|child| child.kind() == "receiver_type")
                    }))
        }
        ReceiverLookupPolicy::ScalaImportsImplicits => {
            matches!(node.kind(), "import_declaration" | "given_definition")
                || (matches!(
                    node.kind(),
                    "val_definition"
                        | "var_definition"
                        | "function_definition"
                        | "class_definition"
                ) && (has_direct_token(node, "implicit")
                    || (0..node.named_child_count()).any(|i| {
                        node.named_child(i).is_some_and(|child| {
                            child.kind() == "modifiers" && has_direct_token(child, "implicit")
                        })
                    })))
        }
        ReceiverLookupPolicy::RustUsesTraits => {
            matches!(node.kind(), "use_declaration" | "trait_item")
        }
        _ => false,
    }
}

fn same_member_lookup_scope<B: IdentityBudget>(
    left: Node<'_>,
    right: Node<'_>,
    policy: ReceiverLookupPolicy,
    budget: &mut B,
) -> Result<bool, IdentityOpenReason> {
    if policy == ReceiverLookupPolicy::ReceiverOnly {
        return Ok(true);
    }
    if policy == ReceiverLookupPolicy::ProofRequired {
        return Ok(false);
    }
    let mut seen = HashSet::new();
    for site in [left, right] {
        let mut ancestor = site.parent();
        while let Some(scope) = ancestor {
            budget.step()?;
            let contains_both = scope.start_byte() <= left.start_byte()
                && left.end_byte() <= scope.end_byte()
                && scope.start_byte() <= right.start_byte()
                && right.end_byte() <= scope.end_byte();
            if seen.insert((scope.start_byte(), scope.end_byte()))
                && (!contains_both || policy == ReceiverLookupPolicy::ScalaImportsImplicits)
            {
                let mut cursor = scope.walk();
                if cursor.goto_first_child() {
                    loop {
                        budget.step()?;
                        let declaration = cursor.node();
                        if lookup_introducing_declaration(declaration, policy) {
                            let visible = |point: Node<'_>| {
                                scope.start_byte() <= point.start_byte()
                                    && point.end_byte() <= scope.end_byte()
                                    && (policy != ReceiverLookupPolicy::ScalaImportsImplicits
                                        || declaration.end_byte() <= point.start_byte())
                            };
                            if visible(left) != visible(right) {
                                return Ok(false);
                            }
                        }
                        if !cursor.goto_next_sibling() {
                            break;
                        }
                    }
                }
            }
            ancestor = scope.parent();
        }
    }
    Ok(true)
}

/// Refute a repeated-condition candidate using only parsed structure. Parentheses
/// around one expression, whitespace and comments are ignored; operand order and
/// all other syntax are retained. Unresolved names never establish a difference
/// when their spellings match. This is a refutation, not a proof of equality.
pub(super) fn structurally_distinct_condition<P: IdentityProofs, B: IdentityBudget>(
    earlier: Node<'_>,
    later: Node<'_>,
    context: &ComparisonContext<'_, P>,
    budget: &mut B,
) -> Result<bool, IdentityOpenReason> {
    if earlier.has_error() || later.has_error() || earlier.is_missing() || later.is_missing() {
        return Err(IdentityOpenReason::SyntaxRecovery);
    }
    let mut stack = vec![(earlier, later)];
    let mut visited = 0;
    let support = language_support_for_hook(context.language, "structural_identity");
    let wrapper_kinds = support.map_or(&[][..], |support| {
        support.identity_transparent_wrapper_kinds()
    });
    while let Some((left, right)) = stack.pop() {
        budget.visit(left, &mut visited, stack.len())?;
        budget.visit(right, &mut visited, stack.len())?;
        if left.has_error() || right.has_error() || left.is_missing() || right.is_missing() {
            return Err(IdentityOpenReason::SyntaxRecovery);
        }
        if context.language == Language::Ruby {
            match ruby_statement_pairs(left, right, stack.len(), budget)? {
                RubyStatementPairs::NotStatementLists => {}
                RubyStatementPairs::DifferentCounts => return Ok(true),
                RubyStatementPairs::Pairs(pairs) => {
                    stack.extend(pairs.into_iter().rev());
                    continue;
                }
            }
        }
        // Match the identity comparator's wrapper handling exactly. In
        // particular, a named comment prevents peeling a wrapper.
        if left.kind() != right.kind() {
            if let Some(inner) = transparent_wrapper_child(left, wrapper_kinds) {
                stack.push((inner, right));
                continue;
            }
            if let Some(inner) = transparent_wrapper_child(right, wrapper_kinds) {
                stack.push((left, inner));
                continue;
            }
        }
        if left.kind() == right.kind()
            && let Some(support) = support
        {
            let left_keeps = support
                .identity_keeps_child_wrapper(left)
                .ok_or(IdentityOpenReason::ComparisonBudget)?;
            let right_keeps = support
                .identity_keeps_child_wrapper(right)
                .ok_or(IdentityOpenReason::ComparisonBudget)?;
            if left_keeps != right_keeps {
                return Ok(true);
            }
        }
        if left.kind() != right.kind() {
            // The identity comparator can equate bare and qualified current or
            // enclosing-type members; unresolved resolution must remain open.
            if let Some(spec) = support.and_then(|support| support.branch_current_object_fields()) {
                let possible_member = |node: Node<'_>| {
                    spec.member(node).is_some()
                        || spec.receiver_and_member(node).is_some()
                        || receiver_member_parts(node, context.language).is_some()
                };
                if possible_member(left) || possible_member(right) {
                    continue;
                }
            }
            return Ok(true);
        }
        // These comparator branches can equate different receiver spellings
        // or declaration names; do not bypass their semantic proof.
        let support = language_support_for_hook(context.language, "structural_identity");
        let special_field = support
            .and_then(|support| support.branch_current_object_fields())
            .is_some_and(|spec| spec.member(left).is_some() || spec.member(right).is_some());
        if special_field
            || left.kind() == "field_access"
            || (context.language == Language::Java && left.kind() == "method_invocation")
            || receiver_member_parts(left, context.language).is_some()
            || receiver_member_parts(right, context.language).is_some()
        {
            // Method/receiver identity may be unresolved or equivalent despite
            // its spelling. Arguments are independent of that choice; only
            // compare them when both calls expose their argument lists.
            if let (Some(left_args), Some(right_args)) = (
                left.child_by_field_name("arguments"),
                right.child_by_field_name("arguments"),
            ) {
                stack.push((left_args, right_args));
            }
            continue;
        }
        if is_nested_callable(left, context.language) {
            // Local binders can be alpha-renamed by the identity comparator.
            continue;
        }
        let (left_children, _) = identity_children(left, support, stack.len(), budget)?;
        let (right_children, _) = identity_children(right, support, stack.len(), budget)?;
        if left_children.len() != right_children.len() {
            return Ok(true);
        }
        if left_children.is_empty() {
            let left_text = context
                .source
                .get(left.byte_range())
                .ok_or(IdentityOpenReason::SyntaxRecovery)?;
            let right_text = context
                .source
                .get(right.byte_range())
                .ok_or(IdentityOpenReason::SyntaxRecovery)?;
            if left_text != right_text {
                // compare_trees cannot establish identical value references
                // with different spellings, except paired subtree binders;
                // those and member selectors are deferred below. This is a
                // structural identity refutation, not value inequality.
                if matches!(left.kind(), "identifier" | "simple_identifier") {
                    let roles = (
                        identifier_role(left, budget)?,
                        identifier_role(right, budget)?,
                    );
                    if roles != (IdentifierRole::Value, IdentifierRole::Value) {
                        continue;
                    }
                    let subtree_binding = |name: &str, subtree: Node<'_>| {
                        context
                            .env
                            .bindings_named(name)
                            .iter()
                            .copied()
                            .any(|index| {
                                subtree_local_binding(context.env, index, subtree)
                                    || subtree_callable_binding(context.env, index, subtree)
                            })
                    };
                    if subtree_binding(left_text, earlier) || subtree_binding(right_text, later) {
                        continue;
                    }
                }
                return Ok(true);
            }
            if matches!(left.kind(), "identifier" | "simple_identifier")
                && identifier_role(left, budget)? == IdentifierRole::Value
                && identifier_role(right, budget)? == IdentifierRole::Value
            {
                let binding = |node: Node<'_>| match binding_of(
                    context.env,
                    left_text,
                    node.start_byte(),
                    Some(Namespace::Value),
                ) {
                    BindingOfOutcome::Reached(index)
                    | BindingOfOutcome::Shadowed { winner: index, .. } => Some(index),
                    _ => None,
                };
                if let (Some(a), Some(b)) = (binding(left), binding(right)) {
                    let same_redeclared_local =
                        matches!(context.language, Language::Go | Language::Ruby)
                            && context.env.bindings[a].kind == BindingKind::Local
                            && context.env.bindings[b].kind == BindingKind::Local
                            && context.env.bindings[a].declaring_scope
                                == context.env.bindings[b].declaring_scope;
                    if a != b
                        && ordinary_binding(context.env, a)
                        && ordinary_binding(context.env, b)
                        && !same_redeclared_local
                        && !subtree_local_binding(context.env, a, earlier)
                        && !subtree_local_binding(context.env, b, later)
                        && !subtree_callable_binding(context.env, a, earlier)
                        && !subtree_callable_binding(context.env, b, later)
                    {
                        return Ok(true);
                    }
                }
            }
            continue;
        }
        for ((left_field, left_child), (right_field, right_child)) in
            left_children.into_iter().zip(right_children).rev()
        {
            if left_field != right_field {
                return Ok(true);
            }
            stack.push((left_child, right_child));
        }
    }
    Ok(false)
}

/// Compare two subtrees node for node.
///
/// A nested callable or local class at matching positions makes an otherwise
/// equal comparison `DeferredBody`: its shape is still compared, so a
/// syntactic difference inside it remains `Distinct`, but its names are not,
/// because its own parameters and locals bind per closure and its captures are
/// not modeled.
pub fn compare_trees<P: IdentityProofs, B: IdentityBudget>(
    earlier: Node<'_>,
    later: Node<'_>,
    context: &ComparisonContext<'_, P>,
    budget: &mut B,
) -> IdentityVerdict {
    if let Err(reason) = budget.charge_comparison() {
        return IdentityVerdict::Open(reason);
    }
    let language = context.language;
    let owner_region = context.owner_region;
    let source = context.source;
    let env = context.env;
    let members = context.members;
    let enclosing_binders = context.enclosing_binders;
    let support = language_support_for_hook(language, "structural_identity");
    let current_object_fields = support.and_then(|support| support.branch_current_object_fields());
    let wrapper_kinds = support.map_or(&[][..], |support| {
        support.identity_transparent_wrapper_kinds()
    });
    let literal_text_kinds =
        support.map_or(&[][..], |support| support.identity_literal_text_kinds());
    let literal_code_delimiters = support.map_or(&[][..], |support| {
        support.identity_literal_code_delimiters()
    });
    let token_gap_kinds = support.map_or(&[][..], |support| support.identity_token_gap_kinds());
    let receiver_lookup = support.map_or(ReceiverLookupPolicy::ProofRequired, |support| {
        support.identity_receiver_lookup()
    });
    // The flag records whether the pair lies inside a nested callable.
    let mut stack = vec![(earlier, later, false)];
    let mut renamed = HashMap::<usize, usize>::new();
    let mut reverse_renamed = HashMap::<usize, usize>::new();
    // Reads resolve after every subtree-local binder is paired, so a read that
    // precedes its binder in source order, such as a comprehension element,
    // still sees the pairing.
    let mut reads = Vec::new();
    let mut receiver_determined_members = HashSet::new();
    let mut deferred = false;
    let mut optional_syntax = false;
    let mut visited = 0;
    while let Some((left, right, nested)) = stack.pop() {
        if let Err(reason) = budget.step() {
            return IdentityVerdict::Open(reason);
        }
        visited += 1;
        if visited > MAX_COMPARISON_TREE_NODES {
            return IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget);
        }
        if left.has_error() || right.has_error() || left.is_missing() || right.is_missing() {
            return IdentityVerdict::Open(IdentityOpenReason::SyntaxRecovery);
        }
        if language == Language::Ruby {
            match ruby_statement_pairs(left, right, stack.len(), budget) {
                Ok(RubyStatementPairs::NotStatementLists) => {}
                Ok(RubyStatementPairs::DifferentCounts) => return IdentityVerdict::Distinct,
                Ok(RubyStatementPairs::Pairs(pairs)) => {
                    stack.extend(
                        pairs
                            .into_iter()
                            .rev()
                            .map(|(left, right)| (left, right, nested)),
                    );
                    continue;
                }
                Err(reason) => return IdentityVerdict::Open(reason),
            }
        }
        // A one-expression wrapper has no independent value or binding. Peel
        // it on either side before comparing kinds and reference identities.
        if left.kind() != right.kind() {
            if let Some(inner) = transparent_wrapper_child(left, wrapper_kinds) {
                stack.push((inner, right, nested));
                continue;
            }
            if let Some(inner) = transparent_wrapper_child(right, wrapper_kinds) {
                stack.push((left, inner, nested));
                continue;
            }
        }
        if left.kind() == right.kind()
            && let Some(support) = support
        {
            let (Some(left_keeps), Some(right_keeps)) = (
                support.identity_keeps_child_wrapper(left),
                support.identity_keeps_child_wrapper(right),
            ) else {
                return IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget);
            };
            if left_keeps != right_keeps {
                return IdentityVerdict::Distinct;
            }
        }
        if !nested
            && let Some(spec) = current_object_fields.as_ref()
            && let (Some(left_member), Some(right_member)) = (spec.member(left), spec.member(right))
            && members.same_storage_field(left_member, right_member)
        {
            // Both receivers denote this object, and both strict targets name
            // the same physical storage slot. Presentation identity alone does
            // not justify this equality; properties and methods never enter it.
            continue;
        }
        if !nested
            && let Some(spec) = current_object_fields.as_ref()
            && let (Some((left_receiver, left_member)), Some((right_receiver, right_member))) = (
                spec.receiver_and_member(left),
                spec.receiver_and_member(right),
            )
            && (left_receiver.kind() == spec.parent_kind
                || right_receiver.kind() == spec.parent_kind)
            && source.get(left_member.byte_range()) == source.get(right_member.byte_range())
        {
            return if members.has_storage_field(left_member)
                && members.has_storage_field(right_member)
            {
                IdentityVerdict::Distinct
            } else {
                IdentityVerdict::Open(IdentityOpenReason::MemberResolutionUnavailable)
            };
        }
        if left.kind() != right.kind() {
            if !nested
                && let Some(spec) = current_object_fields.as_ref()
                && let Some((member, bare)) =
                    [(left, right), (right, left)]
                        .into_iter()
                        .find_map(|(access, bare)| {
                            (bare.kind() == implicit_member_identifier_kind(language)?)
                                .then(|| {
                                    spec.current_member(access)
                                        .or_else(|| {
                                            (language == Language::CSharp)
                                                .then(|| receiver_member_parts(access, language))
                                                .flatten()
                                                .and_then(|(receiver, member)| {
                                                    (receiver.kind() == spec.current_kind)
                                                        .then_some(member)
                                                })
                                        })
                                        .map(|member| (member, bare))
                                })
                                .flatten()
                        })
                && let Some(name) = source.get(bare.byte_range())
                && source.get(member.byte_range()) == Some(name)
            {
                if !allows_implicit_current_object_member(language) {
                    return IdentityVerdict::Distinct;
                }
                return match binding_of(env, name, bare.start_byte(), Some(Namespace::Value)) {
                    BindingOfOutcome::Incomplete(_) => {
                        IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable)
                    }
                    BindingOfOutcome::Reached(index)
                    | BindingOfOutcome::Shadowed { winner: index, .. }
                        if matches!(
                            env.bindings[index].kind,
                            BindingKind::Local
                                | BindingKind::Parameter
                                | BindingKind::PatternBinder
                                | BindingKind::LoopVariable
                                | BindingKind::CatchOrResource
                                | BindingKind::ImportBinder
                                | BindingKind::TypeParameter
                        ) =>
                    {
                        IdentityVerdict::Distinct
                    }
                    BindingOfOutcome::Reached(_)
                    | BindingOfOutcome::Shadowed { .. }
                    | BindingOfOutcome::NoBinding => {
                        if members.same_storage_field(member, bare) {
                            continue;
                        }
                        if bare_name_resolves_to_current_member(language) {
                            continue;
                        }
                        if language == Language::CSharp
                            && (support.is_some_and(|hook| {
                                hook.identity_current_instance_member(member, source)
                            }) || matches!(
                                (members.target_at(member), members.target_at(bare)),
                                (Ok(a), Ok(b)) if a == b
                                    && matches!(a.kind(), CodeUnitType::Field | CodeUnitType::Function)
                            ))
                        {
                            continue;
                        }
                        IdentityVerdict::Open(IdentityOpenReason::MemberResolutionUnavailable)
                    }
                };
            }
            // A type-qualified static member may also be addressed by a bare
            // name, but only the immediately enclosing type can establish it.
            if !nested
                && allows_implicit_current_object_member(language)
                && let Some(spec) = current_object_fields.as_ref()
                && let Some((access, bare)) =
                    [(left, right), (right, left)]
                        .into_iter()
                        .find(|(access, bare)| {
                            access.kind() == spec.access_kind
                                && Some(bare.kind()) == implicit_member_identifier_kind(language)
                        })
                && let Some((receiver, member)) = spec.receiver_and_member(access)
                && let Some(name) = source.get(bare.byte_range())
                && source.get(member.byte_range()) == Some(name)
                && receiver.kind() != spec.parent_kind
                && let Some(qualifier) = source.get(receiver.byte_range())
            {
                match nearest_current_object_owner(access, language, budget) {
                    Ok(Some((_, CurrentObjectOwner::Other))) => {
                        return IdentityVerdict::Open(
                            IdentityOpenReason::MemberResolutionUnavailable,
                        );
                    }
                    Err(reason) => return IdentityVerdict::Open(reason),
                    _ => {}
                }
                let bare_binding = binding_of(env, name, bare.start_byte(), Some(Namespace::Value));
                if let BindingOfOutcome::Reached(index)
                | BindingOfOutcome::Shadowed { winner: index, .. } = bare_binding
                    && matches!(
                        env.bindings[index].kind,
                        BindingKind::Local
                            | BindingKind::Parameter
                            | BindingKind::PatternBinder
                            | BindingKind::LoopVariable
                            | BindingKind::CatchOrResource
                            | BindingKind::ImportBinder
                            | BindingKind::TypeParameter
                    )
                {
                    return IdentityVerdict::Distinct;
                }
                if matches!(bare_binding, BindingOfOutcome::Incomplete(_)) {
                    return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
                }
                if let BindingOfOutcome::Reached(index)
                | BindingOfOutcome::Shadowed { winner: index, .. } = binding_of(
                    env,
                    qualifier,
                    receiver.start_byte(),
                    Some(Namespace::Value),
                ) && matches!(
                    env.bindings[index].kind,
                    BindingKind::Local
                        | BindingKind::Parameter
                        | BindingKind::PatternBinder
                        | BindingKind::LoopVariable
                        | BindingKind::CatchOrResource
                ) {
                    return IdentityVerdict::Distinct;
                }
                match qualifier_is_enclosing_type(
                    receiver, access, language, source, env, members, budget,
                ) {
                    Ok(true) => continue,
                    Ok(false) => {}
                    Err(reason) => return IdentityVerdict::Open(reason),
                }
                return IdentityVerdict::Open(IdentityOpenReason::MemberResolutionUnavailable);
            }
            return IdentityVerdict::Distinct;
        }
        let nested_callable = is_nested_callable(left, language);
        let php_exact_callable =
            language == Language::Php && php_exact_nested_callable(left, right);
        let scala_exact_callable = if language == Language::Scala {
            match scala_nested_callable_is_exact(left, right, env, budget) {
                Ok(exact) => exact,
                Err(reason) if budget.exhausted() => return IdentityVerdict::Open(reason),
                // A local refusal cannot make a closure exact. Keep comparing
                // outer syntax so an independent difference can still refute it.
                Err(_) => false,
            }
        } else {
            false
        };
        let nested = nested || (nested_callable && !(php_exact_callable || scala_exact_callable));
        deferred |= nested;
        if position_dependent(left, language, source) || position_dependent(right, language, source)
        {
            return IdentityVerdict::Distinct;
        }
        if let (Some((left_receiver, left_member)), Some((right_receiver, right_member))) = (
            receiver_member_parts(left, language),
            receiver_member_parts(right, language),
        ) && source.get(left_member.byte_range()).is_some()
            && source.get(left_member.byte_range()) == source.get(right_member.byte_range())
            && !current_object_fields.as_ref().is_some_and(|spec| {
                left_receiver.kind() == spec.parent_kind
                    || right_receiver.kind() == spec.parent_kind
            })
        {
            if source.get(left_receiver.byte_range()) != source.get(right_receiver.byte_range())
                && (type_qualified_receiver(left_receiver, source, env, members)
                    || type_qualified_receiver(right_receiver, source, env, members))
            {
                return IdentityVerdict::Open(IdentityOpenReason::MemberResolutionUnavailable);
            }
            let scope_matches = match same_member_lookup_scope(left, right, receiver_lookup, budget)
            {
                Ok(matches) => matches,
                Err(reason) => return IdentityVerdict::Open(reason),
            };
            if !scope_matches {
                return IdentityVerdict::Open(IdentityOpenReason::MemberResolutionUnavailable);
            }
            if receiver_lookup != ReceiverLookupPolicy::ProofRequired {
                match (
                    members.target_at(left_member),
                    members.target_at(right_member),
                ) {
                    (Ok(a), Ok(b)) if a != b => return IdentityVerdict::Distinct,
                    _ => {}
                }
                receiver_determined_members.insert((left_member.id(), right_member.id()));
            }
        }
        if left.kind() == "field_access" {
            let (Some(left_field), Some(right_field), Some(left_object), Some(right_object)) = (
                left.child_by_field_name("field"),
                right.child_by_field_name("field"),
                left.child_by_field_name("object"),
                right.child_by_field_name("object"),
            ) else {
                return IdentityVerdict::Open(IdentityOpenReason::MissingField);
            };
            if !same_member(left_field, right_field, source, members) {
                return IdentityVerdict::Distinct;
            }
            stack.push((left_object, right_object, nested));
            continue;
        }
        if language == Language::Java && left.kind() == "method_invocation" {
            if left.child_count() > MAX_COMPARISON_TREE_NODES
                || right.child_count() > MAX_COMPARISON_TREE_NODES
                || stack.len() + left.child_count() > MAX_COMPARISON_TREE_NODES
            {
                return IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget);
            }
            let (Some(left_name), Some(right_name)) = (
                left.child_by_field_name("name"),
                right.child_by_field_name("name"),
            ) else {
                return IdentityVerdict::Open(IdentityOpenReason::MissingField);
            };
            if !same_member(left_name, right_name, source, members) {
                return IdentityVerdict::Distinct;
            }
            let (left_children, left_unlisted) =
                match identity_children(left, support, stack.len(), budget) {
                    Ok(children) => children,
                    Err(reason) => return IdentityVerdict::Open(reason),
                };
            let (right_children, right_unlisted) =
                match identity_children(right, support, stack.len(), budget) {
                    Ok(children) => children,
                    Err(reason) => return IdentityVerdict::Open(reason),
                };
            optional_syntax |= left_unlisted != right_unlisted;
            let mut left_children = left_children
                .into_iter()
                .filter(|(field, _)| *field != Some("name"))
                .collect::<Vec<_>>();
            let mut right_children = right_children
                .into_iter()
                .filter(|(field, _)| *field != Some("name"))
                .collect::<Vec<_>>();
            // Java method invocation uses the method namespace. A local or
            // parameter of the same name does not shadow a method call.
            let left_this = explicit_this_receiver(left);
            let right_this = explicit_this_receiver(right);
            let left_implicit = left.child_by_field_name("object").is_none();
            let right_implicit = right.child_by_field_name("object").is_none();
            if (left_this && right_implicit) || (right_this && left_implicit) {
                for children in [&mut left_children, &mut right_children] {
                    children
                        .retain(|(field, child)| *field != Some("object") && child.kind() != ".");
                }
            }
            if left_children.len() != right_children.len() {
                return IdentityVerdict::Distinct;
            }
            for ((left_field, left_child), (right_field, right_child)) in
                left_children.into_iter().zip(right_children).rev()
            {
                if left_field != right_field {
                    return IdentityVerdict::Distinct;
                }
                stack.push((left_child, right_child, nested));
            }
            continue;
        }
        if left.child_count() > MAX_COMPARISON_TREE_NODES
            || right.child_count() > MAX_COMPARISON_TREE_NODES
            || stack.len() + left.child_count() > MAX_COMPARISON_TREE_NODES
        {
            return IdentityVerdict::Open(IdentityOpenReason::ComparisonBudget);
        }
        // Hidden grammar tokens are not children. A literal node that has
        // children still carries their text, which must match.
        if literal_text_kinds.contains(&left.kind()) {
            match (
                uncovered_text(left, source, literal_code_delimiters, budget),
                uncovered_text(right, source, literal_code_delimiters, budget),
            ) {
                (Ok(Some(left_text)), Ok(Some(right_text))) => {
                    if left_text != right_text {
                        return IdentityVerdict::Distinct;
                    }
                }
                (Ok(_), Ok(_)) => return IdentityVerdict::Open(IdentityOpenReason::SyntaxRecovery),
                (Err(reason), _) | (_, Err(reason)) => return IdentityVerdict::Open(reason),
            }
        }
        if token_gap_kinds.contains(&left.kind()) {
            match (
                uncovered_text(left, source, &[], budget),
                uncovered_text(right, source, &[], budget),
            ) {
                (Ok(Some(left_text)), Ok(Some(right_text))) => {
                    // Tree-sitter hides one lexical token per gap. Multiple Rust
                    // separator tokens are a compile error, so trim is enough.
                    // This compares selected token values, not source syntax.
                    let left_tokens = left_text.iter().filter_map(|&(index, text)| {
                        let token = text.trim();
                        (!token.is_empty()).then_some((index, token))
                    });
                    let right_tokens = right_text.iter().filter_map(|&(index, text)| {
                        let token = text.trim();
                        (!token.is_empty()).then_some((index, token))
                    });
                    // Whitespace-only gaps emit nothing, matching absent gaps.
                    if !left_tokens.eq(right_tokens) {
                        return IdentityVerdict::Distinct;
                    }
                }
                (Ok(_), Ok(_)) => return IdentityVerdict::Open(IdentityOpenReason::SyntaxRecovery),
                (Err(reason), _) | (_, Err(reason)) => return IdentityVerdict::Open(reason),
            }
        }
        let (left_children, left_unlisted) =
            match identity_children(left, support, stack.len(), budget) {
                Ok(children) => children,
                Err(reason) => return IdentityVerdict::Open(reason),
            };
        let (right_children, right_unlisted) =
            match identity_children(right, support, stack.len(), budget) {
                Ok(children) => children,
                Err(reason) => return IdentityVerdict::Open(reason),
            };
        optional_syntax |= left_unlisted != right_unlisted;
        if left_children.len() != right_children.len() {
            return IdentityVerdict::Distinct;
        }
        if !left_children.is_empty() {
            for ((left_field, left_child), (right_field, right_child)) in
                left_children.into_iter().zip(right_children).rev()
            {
                if left_field != right_field {
                    return IdentityVerdict::Distinct;
                }
                stack.push((left_child, right_child, nested));
            }
            continue;
        }
        if receiver_determined_members.contains(&(left.id(), right.id())) {
            if source.get(left.byte_range()) != source.get(right.byte_range()) {
                return IdentityVerdict::Distinct;
            }
            continue;
        }
        let is_name = matches!(
            left.kind(),
            "identifier"
                | "simple_identifier"
                | "type_identifier"
                | "shorthand_property_identifier"
                | "shorthand_property_identifier_pattern"
        );
        // A name inside a nested callable may be one of its own binders, so
        // it neither proves nor refutes the comparison, which is deferred.
        if nested && is_name {
            continue;
        }
        let (Some(name), Some(other_name)) = (
            source.get(left.byte_range()),
            source.get(right.byte_range()),
        ) else {
            return IdentityVerdict::Open(IdentityOpenReason::SyntaxRecovery);
        };
        if matches!(
            left.kind(),
            "identifier" | "simple_identifier" | "shorthand_property_identifier_pattern"
        ) {
            // A declaration inside each subtree is a pair of distinct bindings
            // that stand for each other, like a block local in each subtree.
            let binder_at = |node: Node<'_>, spelling: &str, subtree: Node<'_>| {
                env.bindings_named(spelling).iter().copied().find(|index| {
                    let range = env.bindings[*index].range;
                    range.start_byte == node.start_byte()
                        && range.end_byte == node.end_byte()
                        && (subtree_local_binding(env, *index, subtree)
                            || (language == Language::Scala
                                && subtree_callable_binding(env, *index, subtree)))
                })
            };
            match (
                binder_at(left, name, earlier),
                binder_at(right, other_name, later),
            ) {
                (Some(a), Some(b)) => {
                    if env.bindings[a].kind != env.bindings[b].kind
                        || env.bindings[a].hoisting != env.bindings[b].hoisting
                    {
                        return IdentityVerdict::Open(
                            IdentityOpenReason::LexicalBindingUnavailable,
                        );
                    }
                    // A shorthand pattern's spelling is also the property it
                    // destructures.
                    if left.kind() == "shorthand_property_identifier_pattern" && name != other_name
                    {
                        return IdentityVerdict::Distinct;
                    }
                    if renamed.insert(a, b).is_some_and(|prior| prior != b)
                        || reverse_renamed.insert(b, a).is_some_and(|prior| prior != a)
                    {
                        return IdentityVerdict::Open(
                            IdentityOpenReason::LexicalBindingUnavailable,
                        );
                    }
                    continue;
                }
                (Some(_), None) | (None, Some(_)) => {
                    return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
                }
                (None, None) => {}
            }
        }
        if matches!(left.kind(), "identifier" | "simple_identifier") {
            let roles = identifier_role(left, budget).and_then(|left_role| {
                identifier_role(right, budget).map(|right_role| (left_role, right_role))
            });
            let roles = match roles {
                Ok(roles) => roles,
                Err(reason) => return IdentityVerdict::Open(reason),
            };
            match roles {
                // A declaration the environment does not place inside its subtree.
                (IdentifierRole::Binder, IdentifierRole::Binder) => {
                    return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
                }
                (IdentifierRole::Value, IdentifierRole::Value) => reads.push((left, right)),
                // A property, attribute, label or type name at matching
                // positions is the same structured name.
                (IdentifierRole::NonValue, IdentifierRole::NonValue) => {
                    if name != other_name {
                        return IdentityVerdict::Distinct;
                    }
                }
                (IdentifierRole::NonValue, _) | (_, IdentifierRole::NonValue) => {
                    return IdentityVerdict::Open(IdentityOpenReason::NonLocalReference);
                }
                _ => return IdentityVerdict::Distinct,
            }
        } else if left.is_named() && name != other_name {
            return IdentityVerdict::Distinct;
        }
    }
    for (left, right) in reads {
        if let Err(reason) = budget.step() {
            return IdentityVerdict::Open(reason);
        }
        let (Some(name), Some(other_name)) = (
            source.get(left.byte_range()),
            source.get(right.byte_range()),
        ) else {
            return IdentityVerdict::Open(IdentityOpenReason::SyntaxRecovery);
        };
        // A Ruby assignment target is its own binder: the environment starts
        // that binding after the assignment, so a lookup at the target would
        // find an earlier assignment's row or nothing.
        let resolve = |node: Node<'_>, spelling: &str| {
            let own = (language == Language::Ruby)
                .then(|| {
                    env.bindings_named(spelling).iter().copied().find(|index| {
                        let range = env.bindings[*index].range;
                        range.start_byte == node.start_byte() && range.end_byte == node.end_byte()
                    })
                })
                .flatten();
            match own {
                Some(index) => BindingOfOutcome::Reached(index),
                None => binding_of(env, spelling, node.start_byte(), Some(Namespace::Value)),
            }
        };
        let (outcomes, ancestries) = if language == Language::Rust {
            let (a, left_ancestry) =
                binding_of_with_ancestry(env, name, left.start_byte(), Some(Namespace::Value));
            let (b, right_ancestry) = binding_of_with_ancestry(
                env,
                other_name,
                right.start_byte(),
                Some(Namespace::Value),
            );
            ((a, b), (left_ancestry, right_ancestry))
        } else {
            (
                (resolve(left, name), resolve(right, other_name)),
                (None, None),
            )
        };
        if language == Language::Rust
            && (matches!(outcomes.0, BindingOfOutcome::NoBinding)
                || matches!(outcomes.1, BindingOfOutcome::NoBinding))
            && !env.bindings_named(WILDCARD_IMPORT_NAME).is_empty()
            && ((matches!(outcomes.0, BindingOfOutcome::NoBinding)
                && ancestries.0.as_deref().is_some_and(|ancestry| {
                    env.has_visible_wildcard_in(left.start_byte(), ancestry)
                }))
                || (matches!(outcomes.1, BindingOfOutcome::NoBinding)
                    && ancestries.1.as_deref().is_some_and(|ancestry| {
                        env.has_visible_wildcard_in(right.start_byte(), ancestry)
                    })))
        {
            return IdentityVerdict::Open(IdentityOpenReason::NonLocalReference);
        }
        let (a, b) = match outcomes {
            (BindingOfOutcome::Reached(a), BindingOfOutcome::Reached(b)) => (a, b),
            (
                BindingOfOutcome::Shadowed { winner: a, .. },
                BindingOfOutcome::Shadowed { winner: b, .. },
            ) => (a, b),
            (BindingOfOutcome::Reached(a), BindingOfOutcome::Shadowed { winner: b, .. })
            | (BindingOfOutcome::Shadowed { winner: a, .. }, BindingOfOutcome::Reached(b)) => {
                (a, b)
            }
            // One unbound spelling in both subtrees is one global or member
            // lookup from the same scope, unless an enclosing condition declares
            // it with a binder the environment does not model.
            (BindingOfOutcome::NoBinding, BindingOfOutcome::NoBinding) if name == other_name => {
                if enclosing_binders.contains(&name) {
                    return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
                }
                if language == Language::Rust
                    && ancestries.0.as_ref().and_then(|ancestry| ancestry.last())
                        != ancestries.1.as_ref().and_then(|ancestry| ancestry.last())
                {
                    return IdentityVerdict::Open(IdentityOpenReason::NonLocalReference);
                }
                continue;
            }
            (BindingOfOutcome::NoBinding, BindingOfOutcome::NoBinding)
                if members.has_collection_gap()
                    || members.has_site(left)
                    || members.has_site(right) =>
            {
                // Exact resolver targets may distinguish nonlocal operations,
                // even when constants have equal values. Equal presentation
                // CodeUnits can hide different canonical declarations, so they
                // never establish a new equality proof. Distinction grants
                // no stability privilege, including in conditions.
                return match (members.target_at(left), members.target_at(right)) {
                    (Ok(a), Ok(b)) if a != b => IdentityVerdict::Distinct,
                    (Ok(_), Ok(_)) => IdentityVerdict::Open(IdentityOpenReason::NonLocalReference),
                    (Err(reason), _) | (_, Err(reason)) => IdentityVerdict::Open(reason),
                };
            }
            (BindingOfOutcome::NoBinding, _) | (_, BindingOfOutcome::NoBinding) => {
                return IdentityVerdict::Open(IdentityOpenReason::NonLocalReference);
            }
            (BindingOfOutcome::Incomplete(_), _) | (_, BindingOfOutcome::Incomplete(_)) => {
                return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
            }
        };
        // A pattern binder that an enclosing condition declares, such as Java's
        // flow-sensitive pattern variable, is in effect in some regions only and
        // is not represented by the shared lexical environment. Rust's
        // `if let` binders are represented with their exact consequence-body
        // interval by the Rust adapter, so the Rust branch below can compare
        // the pattern binding with an outer binding precisely.
        let declared_by_condition = |index: usize| {
            let range = env.bindings[index].range;
            let within =
                |start: usize, end: usize| start <= range.start_byte && range.end_byte <= end;
            env.bindings[index].kind == BindingKind::PatternBinder
                && within(owner_region.start_byte, owner_region.end_byte)
                && !within(earlier.start_byte(), earlier.end_byte())
                && !within(later.start_byte(), later.end_byte())
        };
        if language != Language::Rust && (declared_by_condition(a) || declared_by_condition(b)) {
            return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
        }
        // Every assignment to a Ruby local is a binding row of its own, but
        // all of them in one method are the same variable. In valid Go, two
        // declarations of one name in one block are a `:=` redeclaration,
        // which assigns the existing variable.
        if matches!(language, Language::Ruby | Language::Go)
            && name == other_name
            && env.bindings[a].kind == BindingKind::Local
            && env.bindings[b].kind == BindingKind::Local
            && env.bindings[a].declaring_scope == env.bindings[b].declaring_scope
        {
            continue;
        }
        if let Some(mapped) = renamed.get(&a) {
            if *mapped != b {
                return IdentityVerdict::Distinct;
            }
            continue;
        }
        if reverse_renamed.contains_key(&b) {
            return IdentityVerdict::Distinct;
        }
        if a != b
            && (subtree_local_binding(env, a, earlier) || subtree_local_binding(env, b, later))
        {
            return IdentityVerdict::Open(IdentityOpenReason::LexicalBindingUnavailable);
        }
        if language == Language::Rust
            && (env.bindings[a].kind == BindingKind::PatternBinder
                || env.bindings[b].kind == BindingKind::PatternBinder)
        {
            if a == b && name == other_name {
                continue;
            }
            return IdentityVerdict::Distinct;
        }
        if !ordinary_binding(env, a) || !ordinary_binding(env, b) {
            if a == b && name == other_name {
                continue;
            }
            return IdentityVerdict::Open(IdentityOpenReason::NonLocalReference);
        }
        if a != b || name != other_name {
            return IdentityVerdict::Distinct;
        }
    }
    // An unclassified comma difference takes precedence over deferred body names.
    if optional_syntax {
        IdentityVerdict::Open(IdentityOpenReason::OptionalSyntax)
    } else if deferred {
        IdentityVerdict::Open(IdentityOpenReason::DeferredBody)
    } else {
        IdentityVerdict::Identical
    }
}

/// Whether `node` evaluates to its own source position, so two spellings of
/// it at different positions are different values: Rust's `line!()` and
/// `column!()`, PHP's case-insensitive `__LINE__` and Ruby's `__LINE__`.
pub(super) fn position_dependent(node: Node<'_>, language: Language, source: &str) -> bool {
    match language {
        Language::Php => {
            return node.kind() == "name"
                && source
                    .get(node.byte_range())
                    .is_some_and(|name| name.eq_ignore_ascii_case("__LINE__"));
        }
        // Ruby uses an identifier in expressions and a `line` token in patterns.
        Language::Ruby => {
            return node.kind() == "line"
                || (node.kind() == "identifier"
                    && source.get(node.byte_range()) == Some("__LINE__"));
        }
        // `__LINE__` and `__COUNTER__` are macros the preprocessor replaces
        // with the line and a running count.
        Language::Cpp => {
            return node.kind() == "identifier"
                && matches!(
                    source.get(node.byte_range()),
                    Some("__LINE__" | "__COUNTER__")
                );
        }
        Language::Rust => {}
        _ => return false,
    }
    if node.kind() != "macro_invocation" {
        return false;
    }
    let Some(mut name) = node.child_by_field_name("macro") else {
        return false;
    };
    if name.kind() == "scoped_identifier"
        && let Some(last) = name.child_by_field_name("name")
    {
        name = last;
    }
    matches!(source.get(name.byte_range()), Some("line" | "column"))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum IdentifierRole {
    Value,
    Binder,
    NonValue,
}

pub(super) fn identifier_role<B: IdentityBudget>(
    node: Node<'_>,
    budget: &mut B,
) -> Result<IdentifierRole, IdentityOpenReason> {
    let Some(parent) = node.parent() else {
        return Ok(IdentifierRole::NonValue);
    };
    if parent.child_count() > MAX_COMPARISON_TREE_NODES {
        return Err(IdentityOpenReason::ComparisonBudget);
    }
    let mut field = None;
    let mut cursor = parent.walk();
    if cursor.goto_first_child() {
        loop {
            budget.step()?;
            if cursor.node() == node {
                field = Some(cursor.field_name());
                break;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if matches!(
        parent.kind(),
        "jsx_opening_element" | "jsx_closing_element" | "jsx_self_closing_element"
    ) {
        return Ok(IdentifierRole::NonValue);
    }
    if parent.kind() == "method_invocation" && field.flatten() != Some("object") {
        return Ok(IdentifierRole::NonValue);
    }
    // Kotlin spells no fields: a member follows `.` in a navigation suffix, a
    // named argument's label precedes its `=`, and a local's name is the
    // direct child of its variable declaration.
    match parent.kind() {
        "navigation_suffix" => return Ok(IdentifierRole::NonValue),
        "value_argument" if node.next_sibling().is_some_and(|next| next.kind() == "=") => {
            return Ok(IdentifierRole::NonValue);
        }
        "variable_declaration" => return Ok(IdentifierRole::Binder),
        _ => {}
    }
    Ok(match field.flatten() {
        Some("name") if parent.kind() == "variable_declarator" => IdentifierRole::Binder,
        Some("name" | "property" | "field" | "attribute" | "key" | "type" | "label") => {
            IdentifierRole::NonValue
        }
        _ => IdentifierRole::Value,
    })
}

pub(super) fn ordinary_binding(env: &EnvironmentFileResult, index: usize) -> bool {
    matches!(
        env.bindings[index].kind,
        BindingKind::Local | BindingKind::Parameter
    )
}

/// Whether a binding is declared inside `subtree` and is in effect nowhere else:
/// a block local, a catch or resource variable, a loop variable or a
/// comprehension target. A Python assignment in a subtree binds a function
/// local, whose activation covers the whole function, so it is not subtree-local.
fn subtree_local_binding(env: &EnvironmentFileResult, index: usize, subtree: Node<'_>) -> bool {
    let binding = &env.bindings[index];
    matches!(
        binding.kind,
        BindingKind::Local
            | BindingKind::PatternBinder
            | BindingKind::LoopVariable
            | BindingKind::CatchOrResource
    ) && subtree.start_byte() <= binding.activation.start_byte
        && binding.activation.end_byte <= subtree.end_byte()
        && subtree.start_byte() <= binding.range.start_byte
        && binding.range.end_byte <= subtree.end_byte()
}

/// Scala callable parameters are separate bindings in each subtree, just like
/// subtree-local declarations. Their activation is wholly inside the subtree even
/// though the shared classifier reserves `subtree_local_binding` for declarations
/// introduced by the subtree itself.
fn subtree_callable_binding(env: &EnvironmentFileResult, index: usize, subtree: Node<'_>) -> bool {
    let binding = &env.bindings[index];
    matches!(binding.kind, BindingKind::Local | BindingKind::Parameter)
        && subtree.start_byte() <= binding.activation.start_byte
        && binding.activation.end_byte <= subtree.end_byte()
        && subtree.start_byte() <= binding.range.start_byte
        && binding.range.end_byte <= subtree.end_byte()
}

pub(super) fn bounded_named_statements<'tree, B: IdentityBudget>(
    node: Node<'tree>,
    pending: usize,
    budget: &mut B,
) -> Result<Vec<Node<'tree>>, IdentityOpenReason> {
    Ok(bounded_non_extra_children(node, pending, budget)?
        .into_iter()
        .map(|(_, child)| child)
        .filter(Node::is_named)
        .collect())
}

enum RubyStatementPairs<'tree> {
    NotStatementLists,
    DifferentCounts,
    Pairs(Vec<(Node<'tree>, Node<'tree>)>),
}

/// Ruby `then` and `else` are statement lists: only their named statements
/// are compared, so an optional `then` keyword or `;` terminator, which the
/// grammar keeps as an anonymous child, never distinguishes two lists.
fn ruby_statement_pairs<'tree, B: IdentityBudget>(
    left: Node<'tree>,
    right: Node<'tree>,
    pending: usize,
    budget: &mut B,
) -> Result<RubyStatementPairs<'tree>, IdentityOpenReason> {
    let statement_list = |node: Node<'_>| matches!(node.kind(), "then" | "else");
    if !(statement_list(left) && statement_list(right)
        || left.kind() == "do" && right.kind() == "do")
    {
        return Ok(RubyStatementPairs::NotStatementLists);
    }
    let left_statements = bounded_named_statements(left, pending, budget)?;
    let right_statements = bounded_named_statements(right, pending, budget)?;
    if left_statements.len() != right_statements.len() {
        return Ok(RubyStatementPairs::DifferentCounts);
    }
    Ok(RubyStatementPairs::Pairs(
        left_statements.into_iter().zip(right_statements).collect(),
    ))
}

/// The text of `node` that none of its children cover, each piece keyed by
/// the number of non-extra children before it. Extras cover their text but
/// do not count. `None` when a range is not on a character boundary of `source`.
/// Delimited embedded code may have whitespace gaps, which are not literal data;
/// unexpected non-whitespace gaps or delimiter shapes fail closed.
fn uncovered_text<'source, B: IdentityBudget>(
    node: Node<'_>,
    source: &'source str,
    code_delimiters: &[(&str, &str)],
    budget: &mut B,
) -> Result<Option<Vec<(usize, &'source str)>>, IdentityOpenReason> {
    let mut pieces = Vec::new();
    let mut position = node.start_byte();
    let mut cursor = node.walk();
    let mut index = 0;
    let mut code_close = None;
    if cursor.goto_first_child() {
        loop {
            budget.step()?;
            let child = cursor.node();
            if child.start_byte() > position {
                let Some(piece) = source.get(position..child.start_byte()) else {
                    return Ok(None);
                };
                if code_close.is_some() {
                    if !piece.trim().is_empty() {
                        return Err(IdentityOpenReason::SyntaxRecovery);
                    }
                } else {
                    pieces.push((index, piece));
                }
            }
            position = child.end_byte();
            if !child.is_extra() {
                if let Some(close) = code_close {
                    if child.kind() == close {
                        code_close = None;
                    } else if code_delimiters
                        .iter()
                        .any(|(open, close)| child.kind() == *open || child.kind() == *close)
                    {
                        return Err(IdentityOpenReason::SyntaxRecovery);
                    }
                } else if let Some((_, close)) = code_delimiters
                    .iter()
                    .find(|(open, _)| child.kind() == *open)
                {
                    code_close = Some(*close);
                } else if code_delimiters
                    .iter()
                    .any(|(_, close)| child.kind() == *close)
                {
                    return Err(IdentityOpenReason::SyntaxRecovery);
                }
                index += 1;
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    if code_close.is_some() {
        return Err(IdentityOpenReason::SyntaxRecovery);
    }
    if node.end_byte() > position {
        let Some(piece) = source.get(position..node.end_byte()) else {
            return Ok(None);
        };
        pieces.push((index, piece));
    }
    Ok(Some(pieces))
}

type IdentityChildren<'tree> = (Vec<(Option<&'static str>, Node<'tree>)>, bool);

/// Select the same children for both identity and structural refutation.
/// A trailing comma, an anonymous `,` after a named child and before the
/// anonymous closing child, is dropped in every parent. The flag reports one
/// whose parent kind the language has not classified as optional, so a
/// difference in its presence stays open instead of proven equal. Literal-text
/// and token-gap parents key their uncovered text by child index, so nothing
/// is dropped from them.
fn identity_children<'tree, B: IdentityBudget>(
    node: Node<'tree>,
    support: Option<&dyn LanguageSupport>,
    pending: usize,
    budget: &mut B,
) -> Result<IdentityChildren<'tree>, IdentityOpenReason> {
    let children = bounded_non_extra_children(node, pending, budget)?;
    if support.is_some_and(|s| {
        s.identity_literal_text_kinds().contains(&node.kind())
            || s.identity_token_gap_kinds().contains(&node.kind())
    }) {
        return Ok((children, false));
    }
    let mut kept = Vec::with_capacity(children.len());
    let mut unlisted_comma = false;
    for (index, &entry) in children.iter().enumerate() {
        let child = entry.1;
        let trailing_comma = !child.is_named()
            && child.kind() == ","
            && index > 0
            && children[index - 1].1.is_named()
            && index + 2 == children.len()
            && !children[index + 1].1.is_named();
        unlisted_comma |= trailing_comma
            && !support.is_some_and(|s| s.identity_trailing_comma_kinds().contains(&node.kind()));
        let optional = trailing_comma
            || support.is_some_and(|s| s.identity_optional_child(node, &children, index));
        if !optional {
            kept.push(entry);
        }
    }
    Ok((kept, unlisted_comma))
}

/// Admit each inspected child before filtering or retaining it. A bounded
/// temporary list keeps field names and source order for paired comparisons.
pub(super) fn bounded_non_extra_children<'tree, B: IdentityBudget>(
    node: Node<'tree>,
    pending: usize,
    budget: &mut B,
) -> Result<Vec<(Option<&'static str>, Node<'tree>)>, IdentityOpenReason> {
    if node.child_count() > MAX_COMPARISON_TREE_NODES
        || pending + node.child_count() > MAX_COMPARISON_TREE_NODES
    {
        return Err(IdentityOpenReason::ComparisonBudget);
    }
    let mut children = Vec::new();
    let mut cursor = node.walk();
    if cursor.goto_first_child() {
        loop {
            budget.step()?;
            let child = cursor.node();
            if !child.is_extra() {
                children.push((cursor.field_name(), child));
            }
            if !cursor.goto_next_sibling() {
                break;
            }
        }
    }
    Ok(children)
}

/// Whether a Java member selector at matching positions names the same member.
/// Matching trees give the selectors the same receiver and arguments, so an
/// equal spelling is the same lookup; two resolved targets can still show
/// that the lookups differ.
fn same_member<P: IdentityProofs>(
    left: Node<'_>,
    right: Node<'_>,
    source: &str,
    members: &P,
) -> bool {
    match (members.target_at(left), members.target_at(right)) {
        (Ok(a), Ok(b)) => a == b,
        _ => source.get(left.byte_range()) == source.get(right.byte_range()),
    }
}

fn explicit_this_receiver(invocation: Node<'_>) -> bool {
    invocation
        .child_by_field_name("object")
        .is_some_and(|object| object.kind() == "this")
}

/// A nested callable or local class creates a new closure or class per subtree.
/// Its captures and class identity are not modeled, so its equivalence stays
/// open rather than inferred from matching syntax. PHP is the exception for
/// by-value closures and arrows: its lexical environment gives each parameter,
/// capture and local an exact binding, so their bodies can be compared.
/// The kinds cover the Java, JavaScript, TypeScript and Python grammars; a
/// Python decorated definition is covered by the definition it wraps.
pub(super) fn is_nested_callable(node: Node<'_>, language: Language) -> bool {
    // A Ruby `block` is a closure; elsewhere a `block` is a statement block.
    if language == Language::Ruby {
        return node.is_named()
            && matches!(
                node.kind(),
                "method"
                    | "singleton_method"
                    | "block"
                    | "do_block"
                    | "lambda"
                    | "class"
                    | "module"
                    | "singleton_class"
            );
    }
    node.is_named()
        && matches!(
            node.kind(),
            // Java. `class_body` also covers an anonymous class.
            "lambda_expression"
                | "method_declaration"
                | "constructor_declaration"
                | "class_declaration"
                | "record_declaration"
                | "enum_declaration"
                | "interface_declaration"
                | "class_body"
                // JavaScript and TypeScript.
                | "function_declaration"
                | "function_expression"
                | "generator_function"
                | "generator_function_declaration"
                | "arrow_function"
                | "method_definition"
                | "class"
                | "abstract_class_declaration"
                // Python.
                | "function_definition"
                | "lambda"
                | "class_definition"
                // Rust. An async block's body runs when it is awaited.
                | "closure_expression"
                | "function_item"
                | "impl_item"
                | "trait_item"
                | "mod_item"
                | "async_block"
                // Go.
                | "func_literal"
                // C and C++, beyond the shared lambda and function kinds.
                | "class_specifier"
                | "struct_specifier"
                | "union_specifier"
                // C#, beyond the shared lambda and class-like kinds.
                | "anonymous_method_expression"
                | "local_function_statement"
                | "struct_declaration"
                | "record_struct_declaration"
                // Kotlin, beyond the shared function, class and
                // `anonymous_function` (PHP's closure kind too) kinds.
                | "lambda_literal"
                | "object_declaration"
                | "object_literal"
                | "companion_object"
                // PHP, beyond the shared function, method, class, interface,
                // enum and arrow-function kinds.
                | "anonymous_function"
                | "anonymous_class"
                | "trait_declaration"
                // Scala, beyond the shared `lambda_expression`,
                // `function_definition` and `class_definition`. `new T { .. }`
                // is an anonymous class.
                | "object_definition"
                | "trait_definition"
                | "given_definition"
                | "instance_expression"
        )
}

/// Whether a Scala nested callable can be compared through the lexical
/// environment. Lambdas and local `def`s have environment rows for their
/// parameters and locals. An anonymous `new T { ... }` is an instance with a
/// distinct class identity, so it remains deferred even when its body text
/// matches. Deferred parameter and lazy-value shapes also retain uncertainty.
pub(super) fn scala_nested_callable_is_exact<B: IdentityBudget>(
    left: Node<'_>,
    right: Node<'_>,
    env: &EnvironmentFileResult,
    budget: &mut B,
) -> Result<bool, IdentityOpenReason> {
    if left.kind() != right.kind()
        || !matches!(left.kind(), "lambda_expression" | "function_definition")
        || !env.completeness.is_complete()
    {
        return Ok(false);
    }
    let mut stack = vec![left, right];
    let mut visited = 0;
    while let Some(node) = stack.pop() {
        budget.visit(node, &mut visited, stack.len())?;
        if node.has_error() || node.is_missing() {
            return Ok(false);
        }
        if matches!(
            node.kind(),
            "by_name_type"
                | "lazy_parameter_type"
                | "repeated_parameter_type"
                | "lazy_modifier"
                | "lazy"
        ) {
            return Ok(false);
        }
        stack.extend(
            bounded_non_extra_children(node, stack.len(), budget)?
                .into_iter()
                .map(|(_, child)| child),
        );
    }
    Ok(true)
}

fn php_exact_nested_callable(left: Node<'_>, right: Node<'_>) -> bool {
    if left.kind() != right.kind() {
        return false;
    }
    match left.kind() {
        "arrow_function" => true,
        "anonymous_function" => {
            !php_callable_has_by_ref_capture(left) && !php_callable_has_by_ref_capture(right)
        }
        _ => false,
    }
}

pub(super) fn php_callable_has_by_ref_capture(node: Node<'_>) -> bool {
    if node.kind() != "anonymous_function" {
        return false;
    }
    let mut cursor = node.walk();
    node.named_children(&mut cursor)
        .filter(|child| child.kind() == "anonymous_function_use_clause")
        .any(|use_clause| {
            has_direct_token(use_clause, "by_ref")
                || has_direct_token(use_clause, "reference_modifier")
                || has_direct_token(use_clause, "&")
        })
}

/// Position-free identity of a facts node and its ancestor chain.
pub fn canonical_ast_key_with_visit(
    facts: &super::facts::FileFacts,
    node_id: u32,
    mut visit: impl FnMut(&super::facts::NormalizedNode) -> bool,
) -> Option<String> {
    let mut segments = Vec::new();
    let mut current = Some(node_id);
    while let Some(node_id) = current {
        let node = facts.node(node_id);
        if !visit(node) {
            return None;
        }
        segments.push((
            node.kind.label(),
            node.name.map(|name| name.text(facts.source())),
        ));
        current = node.parent;
    }
    segments.reverse();
    let semantic_key = bounded_canonical_ast_key(&segments)?;
    Some(semantic_key)
}

const MAX_CANONICAL_AST_KEY_BYTES: usize = 256;

/// Serialize an ancestor chain into a canonical AST key that fits the stable
/// identity limit. Deeply nested matches (closures in closures, generated
/// code) can exceed it, so the middle of the chain is deterministically
/// replaced by a digest segment while the outermost and innermost context is
/// kept verbatim; the digest covers the full chain, so distinct chains keep
/// distinct keys.
fn bounded_canonical_ast_key(segments: &[(&str, Option<&str>)]) -> Option<String> {
    let full = serde_json::to_string(segments).ok()?;
    if full.len() <= MAX_CANONICAL_AST_KEY_BYTES {
        return Some(full);
    }
    let digest: [u8; 32] = <sha2::Sha256 as sha2::Digest>::digest(full.as_bytes()).into();
    let mut elided_name = String::with_capacity(33);
    elided_name.push('h');
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        write!(elided_name, "{byte:02x}").ok()?;
    }
    for keep in (0..=3usize).rev() {
        if segments.len() < keep.saturating_mul(2) {
            continue;
        }
        let mut compact: Vec<(&str, Option<&str>)> = Vec::with_capacity(keep * 2 + 1);
        compact.extend_from_slice(&segments[..keep]);
        compact.push(("elided", Some(elided_name.as_str())));
        compact.extend_from_slice(&segments[segments.len() - keep..]);
        let key = serde_json::to_string(&compact).ok()?;
        if key.len() <= MAX_CANONICAL_AST_KEY_BYTES {
            return Some(key);
        }
    }
    None
}

#[cfg(test)]
mod canonical_key_tests {
    use super::bounded_canonical_ast_key;

    #[test]
    fn canonical_ast_keys_stay_within_the_stable_identity_limit() {
        let shallow = vec![("module", None), ("function", Some("run"))];
        let key = bounded_canonical_ast_key(&shallow).expect("shallow key");
        assert_eq!(key, serde_json::to_string(&shallow).expect("json"));

        // A chain deep enough to overflow 256 bytes verbatim (closures in
        // closures) must still produce a valid bounded key that keeps the
        // outermost and innermost context and stays deterministic.
        let deep: Vec<(&str, Option<&str>)> = (0..40)
            .map(|depth| {
                if depth % 2 == 0 {
                    ("call", Some("unwrap_or_else_with_a_long_name"))
                } else {
                    ("lambda", None)
                }
            })
            .collect();
        let key = bounded_canonical_ast_key(&deep).expect("bounded key");
        assert!(key.len() <= 256, "key must fit the identity limit: {key}");
        let segments: Vec<(String, Option<String>)> =
            serde_json::from_str(&key).expect("bounded key stays canonical JSON");
        assert!(
            segments.iter().any(|(kind, name)| kind == "elided"
                && name.as_deref().is_some_and(|name| name.starts_with('h'))),
            "long chains elide their middle: {key}"
        );
        assert_eq!(
            segments.first().map(|(kind, _)| kind.as_str()),
            Some("call")
        );
        assert_eq!(
            segments.last().map(|(kind, _)| kind.as_str()),
            Some("lambda")
        );
        assert_eq!(
            bounded_canonical_ast_key(&deep).expect("deterministic"),
            key
        );

        // Distinct chains must keep distinct keys even when both are elided.
        let mut other = deep.clone();
        other[20] = ("call", Some("a_different_middle_segment"));
        assert_ne!(bounded_canonical_ast_key(&other).expect("other key"), key);
    }
}
