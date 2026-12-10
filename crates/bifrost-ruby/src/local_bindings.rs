//! Ruby local-binding analysis, shared by the semantic lowering and the
//! structural spec.
//!
//! Ruby decides "local-variable read versus zero-argument bare call" lexically:
//! an identifier read is a local read when a parameter or an assignment to the
//! same name appears lexically before it inside the same method, block, or
//! lambda. This module owns that rule as a [`LocalBindingTimeline`] per
//! callable: the set of names bound on entry (parameters, inherited captures)
//! plus the byte offset at which each assigned name becomes active.
//!
//! The semantic lowering (`bifrost-analysis`, `analyzer/ruby/semantic.rs`)
//! charges every traversal step against a semantic budget and polls
//! cancellation; the structural spec runs the same collection unbudgeted while
//! building its per-file call-site context. Both cost models plug in through
//! [`LocalBindingBudget`], so there is exactly one implementation of the
//! binding rule.

use brokk_bifrost_core::analyzer::common::try_node_source_text;
use brokk_bifrost_core::hash::{HashMap, HashSet};
use tree_sitter::Node;

/// The cost and cancellation seam of the shared collection walk.
///
/// The charging points map one-to-one onto the semantic lowering's original
/// accounting: one [`enter_node`](Self::enter_node) per iterative node visit,
/// one [`before_insert`](Self::before_insert) cancellation poll per attempted
/// name insertion, and one [`charge_name`](Self::charge_name) per newly owned
/// name string.
pub trait LocalBindingBudget {
    type Error;
    /// One traversal entry: poll cancellation and charge one visited node.
    fn enter_node(&mut self) -> Result<(), Self::Error>;
    /// Poll cancellation before a name insertion is attempted.
    fn before_insert(&mut self) -> Result<(), Self::Error>;
    /// Charge the owned bytes of a newly recorded name.
    fn charge_name(&mut self, name: &str) -> Result<(), Self::Error>;

    /// Optional execution-memory owner for structural preparation.
    fn memory_admission(
        &mut self,
    ) -> Option<&mut dyn brokk_bifrost_core::analyzer::structural::admission::StructuralAdmission>
    {
        None
    }

    /// Convert a refusal from an owner returned by `memory_admission`.
    fn memory_error(
        error: brokk_bifrost_core::execution_memory_budget::MemoryBudgetExceeded,
    ) -> Self::Error {
        panic!("unbounded local binding budget cannot refuse memory: {error:?}")
    }
}

pub(crate) fn push_admitted<T, B: LocalBindingBudget>(
    values: &mut Vec<T>,
    value: T,
    budget: &mut B,
) -> Result<(), B::Error> {
    if let Some(admission) = budget.memory_admission() {
        brokk_bifrost_core::analyzer::structural::admission::try_push(values, value, admission)
            .map_err(B::memory_error)
    } else {
        values.push(value);
        Ok(())
    }
}

pub(crate) fn drop_admitted_vec<T, B: LocalBindingBudget>(values: Vec<T>, budget: &mut B) {
    let bytes =
        brokk_bifrost_core::analyzer::structural::admission::vec_bytes::<T>(values.capacity())
            .expect("admitted vector capacity");
    drop(values);
    if let Some(admission) = budget.memory_admission() {
        admission.release(bytes);
    }
}

fn admit_name<B: LocalBindingBudget>(name: &str, budget: &mut B) -> Result<(), B::Error> {
    if let Some(admission) = budget.memory_admission() {
        brokk_bifrost_core::analyzer::structural::admission::reserve_array::<u8>(
            name.len(),
            admission,
        )
        .map_err(B::memory_error)?;
    }
    Ok(())
}

/// The unbudgeted cost model for callers without an execution-memory owner.
#[derive(Debug, Default)]
pub struct UnboundedLocalBindingBudget;

impl LocalBindingBudget for UnboundedLocalBindingBudget {
    type Error = std::convert::Infallible;

    fn enter_node(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn before_insert(&mut self) -> Result<(), Self::Error> {
        Ok(())
    }

    fn charge_name(&mut self, _name: &str) -> Result<(), Self::Error> {
        Ok(())
    }
}

/// When each local name of one callable is in effect.
///
/// `entry_bindings` are bound over the whole callable (parameters, numbered
/// block parameters, inherited captures). `activations` map an assigned name
/// to the earliest byte offset of an assignment target with that name; the
/// name reads as a local at any byte at or after that offset.
#[derive(Clone, Default)]
pub struct LocalBindingTimeline {
    entry_bindings: HashSet<Box<str>>,
    activations: HashMap<Box<str>, usize>,
}

impl LocalBindingTimeline {
    pub fn is_active_at(&self, name: &str, source_byte: usize) -> bool {
        self.entry_bindings.contains(name)
            || self
                .activations
                .get(name)
                .is_some_and(|activation| *activation <= source_byte)
    }

    /// Every assignment-activated name with the byte offset at which it
    /// becomes active, in unspecified order.
    pub fn activations(&self) -> impl Iterator<Item = (&str, usize)> {
        self.activations
            .iter()
            .map(|(name, start)| (name.as_ref(), *start))
    }

    pub fn active_names_at(&self, source_byte: usize) -> Vec<&str> {
        let mut names = self
            .entry_bindings
            .iter()
            .map(Box::as_ref)
            .chain(
                self.activations
                    .iter()
                    .filter(|(_, activation)| **activation <= source_byte)
                    .map(|(name, _)| name.as_ref()),
            )
            .collect::<Vec<_>>();
        names.sort_unstable();
        names
    }
}

pub struct LocalBindingCollection {
    pub timeline: LocalBindingTimeline,
    pub has_parameter_defaults: bool,
}

struct LocalBindingCollector<'source, 'request, B: LocalBindingBudget> {
    source: &'source str,
    timeline: LocalBindingTimeline,
    has_parameter_defaults: bool,
    budget: &'request mut B,
}

impl<'source, 'request, B: LocalBindingBudget> LocalBindingCollector<'source, 'request, B> {
    fn new(source: &'source str, budget: &'request mut B) -> Self {
        Self {
            source,
            timeline: LocalBindingTimeline::default(),
            has_parameter_defaults: false,
            budget,
        }
    }

    fn visit(&mut self) -> Result<(), B::Error> {
        self.budget.enter_node()
    }

    fn insert_entry_name(&mut self, name: &str) -> Result<(), B::Error> {
        self.budget.before_insert()?;
        if self.timeline.entry_bindings.contains(name) {
            return Ok(());
        }
        if self.timeline.activations.remove(name).is_none() {
            self.budget.charge_name(name)?;
            admit_name(name, self.budget)?;
        }
        if let Some(admission) = self.budget.memory_admission() {
            brokk_bifrost_core::analyzer::structural::admission::try_insert_set(
                &mut self.timeline.entry_bindings,
                name.into(),
                admission,
            )
            .map_err(B::memory_error)?;
        } else {
            self.timeline.entry_bindings.insert(name.into());
        }
        Ok(())
    }

    fn insert_activation(&mut self, name: &str, source_byte: usize) -> Result<(), B::Error> {
        self.budget.before_insert()?;
        if self.timeline.entry_bindings.contains(name) {
            return Ok(());
        }
        if let Some(activation) = self.timeline.activations.get_mut(name) {
            *activation = (*activation).min(source_byte);
            return Ok(());
        }
        self.budget.charge_name(name)?;
        admit_name(name, self.budget)?;
        if let Some(admission) = self.budget.memory_admission() {
            brokk_bifrost_core::analyzer::structural::admission::try_insert(
                &mut self.timeline.activations,
                name.into(),
                source_byte,
                admission,
            )
            .map_err(B::memory_error)?;
        } else {
            self.timeline.activations.insert(name.into(), source_byte);
        }
        Ok(())
    }

    fn insert_entry_identifier(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        if node.kind() == "identifier"
            && let Some(name) = try_node_source_text(node, self.source)
        {
            self.insert_entry_name(name)?;
        }
        Ok(())
    }

    fn insert_activation_identifier(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        if node.kind() == "identifier"
            && let Some(name) = try_node_source_text(node, self.source)
        {
            self.insert_activation(name, node.start_byte())?;
        }
        Ok(())
    }

    fn collect_parameters(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        use brokk_bifrost_core::analyzer::tree_walk::{
            WalkControl, try_walk_named_children_preorder_control,
        };
        try_walk_named_children_preorder_control(node, |current| {
            self.visit()?;
            match current.kind() {
                "identifier" => self.insert_entry_identifier(current)?,
                "optional_parameter"
                | "keyword_parameter"
                | "splat_parameter"
                | "hash_splat_parameter"
                | "block_parameter" => {
                    self.has_parameter_defaults |= current.kind() == "optional_parameter"
                        || (current.kind() == "keyword_parameter"
                            && current.child_by_field_name("value").is_some());
                    if let Some(name) = current.child_by_field_name("name") {
                        self.insert_entry_identifier(name)?;
                    }
                }
                "method_parameters"
                | "lambda_parameters"
                | "block_parameters"
                | "destructured_parameter" => return Ok(WalkControl::Continue),
                _ => {}
            }
            Ok(WalkControl::SkipChildren)
        })
    }

    fn collect_assignment(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        use brokk_bifrost_core::analyzer::tree_walk::{
            WalkControl, try_walk_named_children_preorder_control,
        };
        try_walk_named_children_preorder_control(node, |current| {
            self.visit()?;
            match current.kind() {
                "identifier" => self.insert_activation_identifier(current)?,
                "left_assignment_list"
                | "right_assignment_list"
                | "destructured_left_assignment"
                | "rest_assignment"
                | "exception_variable" => return Ok(WalkControl::Continue),
                _ => {}
            }
            Ok(WalkControl::SkipChildren)
        })
    }

    fn collect_pattern(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        let mut stack = Vec::new();
        push_admitted(&mut stack, node, self.budget)?;
        while let Some(current) = stack.pop() {
            self.visit()?;
            match current.kind() {
                "identifier" => self.insert_activation_identifier(current)?,
                "as_pattern" => {
                    if let Some(name) = current.child_by_field_name("name") {
                        self.insert_activation_identifier(name)?;
                    }
                    if let Some(value) = current.child_by_field_name("value") {
                        push_admitted(&mut stack, value, self.budget)?;
                    }
                }
                "keyword_pattern" => {
                    if let Some(value) = current.child_by_field_name("value") {
                        push_admitted(&mut stack, value, self.budget)?;
                    } else if let Some(key) = current.child_by_field_name("key")
                        && let Some(name) = try_node_source_text(key, self.source)
                    {
                        self.insert_activation(
                            name.strip_suffix(':').unwrap_or(name),
                            key.start_byte(),
                        )?;
                    }
                }
                "splat_parameter" | "hash_splat_parameter" => {
                    if let Some(name) = current.child_by_field_name("name") {
                        self.insert_activation_identifier(name)?;
                    }
                }
                "variable_reference_pattern" | "expression_reference_pattern" => {}
                "array_pattern" | "find_pattern" | "hash_pattern" => {
                    let class_id = current.child_by_field_name("class").map(|class| class.id());
                    for index in (0..current.named_child_count()).rev() {
                        let child = current.named_child(index).expect("named child exists");
                        if Some(child.id()) != class_id {
                            push_admitted(&mut stack, child, self.budget)?;
                        }
                    }
                }
                "alternative_pattern" | "parenthesized_pattern" => {
                    for index in (0..current.named_child_count()).rev() {
                        let child = current.named_child(index).expect("named child exists");
                        push_admitted(&mut stack, child, self.budget)?;
                    }
                }
                _ => {}
            }
        }
        drop_admitted_vec(stack, self.budget);
        Ok(())
    }

    fn collect_write(&mut self, node: Node<'_>) -> Result<(), B::Error> {
        match node.kind() {
            "assignment" | "operator_assignment" => {
                if let Some(left) = node.child_by_field_name("left") {
                    self.collect_assignment(left)?;
                }
            }
            "for" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    self.collect_assignment(pattern)?;
                }
            }
            "rescue" => {
                if let Some(variable) = node.child_by_field_name("variable") {
                    self.collect_assignment(variable)?;
                }
            }
            "match_pattern" | "test_pattern" | "in_clause" => {
                if let Some(pattern) = node.child_by_field_name("pattern") {
                    self.collect_pattern(pattern)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(self) -> LocalBindingCollection {
        LocalBindingCollection {
            timeline: self.timeline,
            has_parameter_defaults: self.has_parameter_defaults,
        }
    }
}

/// Collect only the local targets written by one assignment, pattern match,
/// loop binding, or rescue binding. Descendant statements are not traversed.
/// Control-flow clients own execution order while sharing binding semantics.
pub fn collect_local_write<B: LocalBindingBudget>(
    source: &str,
    node: Node<'_>,
    budget: &mut B,
) -> Result<LocalBindingTimeline, B::Error> {
    let mut collector = LocalBindingCollector::new(source, budget);
    collector.visit()?;
    collector.collect_write(node)?;
    Ok(collector.finish().timeline)
}

/// The parameter list of `callable`, which for a `lambda` node hangs off the
/// block or do-block wrapper that is its body.
pub fn callable_parameters<'tree>(callable: Node<'tree>, body: Node<'tree>) -> Option<Node<'tree>> {
    callable.child_by_field_name("parameters").or_else(|| {
        (callable.kind() == "lambda")
            .then(|| body.child_by_field_name("parameters"))
            .flatten()
    })
}

/// Collect the local-binding timeline of one callable.
///
/// `callable` is the callable node (`method`, `singleton_method`, `lambda`,
/// `block`, `do_block`, or a class/module/program scope root) and `body` its
/// executable body. `inherited` seeds captures for lambdas and blocks: the
/// enclosing callable's timeline and the byte offset at which the nested
/// callable appears, so only bindings already active there are captured.
pub fn collect_local_bindings<B: LocalBindingBudget>(
    source: &str,
    callable: Node<'_>,
    body: Node<'_>,
    inherited: Option<(&LocalBindingTimeline, usize)>,
    budget: &mut B,
) -> Result<LocalBindingCollection, B::Error> {
    let mut collector = LocalBindingCollector::new(source, budget);
    let parameters = callable_parameters(callable, body);
    if let Some(parameters) = parameters {
        collector.collect_parameters(parameters)?;
    }
    if matches!(callable.kind(), "lambda" | "block" | "do_block") && parameters.is_none() {
        for name in ["_1", "_2", "_3", "_4", "_5", "_6", "_7", "_8", "_9", "it"] {
            collector.insert_entry_name(name)?;
        }
    }
    if let Some((inherited, source_byte)) = inherited {
        let mut names = Vec::new();
        for name in inherited.entry_bindings.iter().map(Box::as_ref).chain(
            inherited
                .activations
                .iter()
                .filter(|(_, activation)| **activation <= source_byte)
                .map(|(name, _)| name.as_ref()),
        ) {
            push_admitted(&mut names, name, collector.budget)?;
        }
        names.sort_unstable();
        for &name in &names {
            collector.insert_entry_name(name)?;
        }
        drop_admitted_vec(names, collector.budget);
    }

    let mut walk = |root| {
        use brokk_bifrost_core::analyzer::tree_walk::{
            WalkControl, try_walk_named_children_preorder_control,
        };
        try_walk_named_children_preorder_control(root, |node| {
            if node != root
                && node.id() != body.id()
                && matches!(
                    node.kind(),
                    "method"
                        | "singleton_method"
                        | "lambda"
                        | "block"
                        | "do_block"
                        | "class"
                        | "module"
                        | "singleton_class"
                )
            {
                return Ok(WalkControl::SkipChildren);
            }
            collector.visit()?;
            collector.collect_write(node)?;
            Ok(WalkControl::Continue)
        })
    };
    if let Some(parameters) = parameters.filter(|parameters| {
        parameters.start_byte() < body.start_byte() || parameters.end_byte() > body.end_byte()
    }) {
        walk(parameters)?;
    }
    walk(body)?;
    Ok(collector.finish())
}

/// Primary extraction shares the same binding interpretation as request-time
/// lowering, but receives body nodes from the coordinated language driver.
#[derive(Default)]
pub(crate) struct PrimaryLocalBindings {
    timelines: Vec<LocalBindingTimeline>,
    extents: Vec<(std::ops::Range<usize>, Option<std::ops::Range<usize>>)>,
}

impl PrimaryLocalBindings {
    pub(crate) fn enter_scope(
        &mut self,
        source: &str,
        scope: Node<'_>,
        parent: Option<usize>,
    ) -> usize {
        let mut budget = UnboundedLocalBindingBudget;
        let mut collector = LocalBindingCollector::new(source, &mut budget);
        let body = scope.child_by_field_name("body").unwrap_or(scope);
        let parameters = callable_parameters(scope, body);
        if let Some(parameters) = parameters {
            collector
                .collect_parameters(parameters)
                .unwrap_or_else(|never| match never {});
        }
        if matches!(scope.kind(), "lambda" | "block" | "do_block") {
            if parameters.is_none() {
                for name in ["_1", "_2", "_3", "_4", "_5", "_6", "_7", "_8", "_9", "it"] {
                    collector
                        .insert_entry_name(name)
                        .unwrap_or_else(|never| match never {});
                }
            }
            if let Some(parent) = parent {
                for name in self.timelines[parent].active_names_at(scope.start_byte()) {
                    collector
                        .insert_entry_name(name)
                        .unwrap_or_else(|never| match never {});
                }
            }
        }
        let id = self.timelines.len();
        self.timelines.push(collector.finish().timeline);
        self.extents.push((
            body.byte_range(),
            parameters
                .filter(|parameters| {
                    parameters.start_byte() < body.start_byte()
                        || parameters.end_byte() > body.end_byte()
                })
                .map(|parameters| parameters.byte_range()),
        ));
        id
    }

    pub(crate) fn observe(&mut self, source: &str, scope: usize, node: Node<'_>) {
        let (body, parameters) = &self.extents[scope];
        let inside = |extent: &std::ops::Range<usize>| {
            extent.start <= node.start_byte() && node.end_byte() <= extent.end
        };
        if !inside(body) && !parameters.as_ref().is_some_and(inside) {
            return;
        }
        let mut budget = UnboundedLocalBindingBudget;
        let mut collector = LocalBindingCollector {
            source,
            timeline: std::mem::take(&mut self.timelines[scope]),
            has_parameter_defaults: false,
            budget: &mut budget,
        };
        collector
            .collect_write(node)
            .unwrap_or_else(|never| match never {});
        self.timelines[scope] = collector.finish().timeline;
    }

    pub(crate) fn is_active(&self, scope: usize, name: &str, position: usize) -> bool {
        self.timelines[scope].is_active_at(name, position)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::declarations::parse_ruby_tree;

    #[test]
    fn callable_parameter_grammar_keeps_keyword_defaults_and_nested_lambdas_separate() {
        for (source, kind, expected_parameters, defaults) in [
            (
                "def f(required:); nil; end",
                "method",
                Some("(required:)"),
                false,
            ),
            (
                "def f(optional: side_effect()); nil; end",
                "method",
                Some("(optional: side_effect())"),
                true,
            ),
            ("def f = ->(x = side_effect()) { x }", "method", None, false),
            ("def f = ->(x) { x }", "method", None, false),
            (
                "->(x = side_effect()) { x }",
                "lambda",
                Some("(x = side_effect())"),
                true,
            ),
            ("->(x) { x }", "lambda", Some("(x)"), false),
        ] {
            let tree = parse_ruby_tree(source).expect("Ruby grammar");
            assert!(!tree.root_node().has_error(), "{source}");
            let callable = tree.root_node().named_child(0).expect("callable");
            assert_eq!(callable.kind(), kind, "{source}");
            let body = callable.child_by_field_name("body").expect("callable body");
            let parameters = callable_parameters(callable, body);
            assert_eq!(
                parameters.map(|node| &source[node.byte_range()]),
                expected_parameters,
                "{source}"
            );
            let collection = collect_local_bindings(
                source,
                callable,
                body,
                None,
                &mut UnboundedLocalBindingBudget,
            )
            .unwrap();
            assert_eq!(collection.has_parameter_defaults, defaults, "{source}");
            assert_eq!(
                collection.timeline.is_active_at("x", body.end_byte()),
                kind == "lambda",
                "{source}"
            );
        }
    }
}
