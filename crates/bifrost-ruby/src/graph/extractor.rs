use crate::declarations::{
    RubyFieldScope, extract_name_segments, parse_ruby_tree, ruby_variable_field_name,
};
use crate::graph::hits::{
    record_self_receiver_usage_hit, record_unproven_usage_hit, record_usage_hit,
};
use crate::graph::resolver::{
    ExplicitReceiverLookup, FactoryInferenceFrame, FactoryInferenceKey, FactoryMethodOutcome,
    ReceiverMode, ReceiverType, RubyConstantOutcome, RubyMethodLookupMode, RubySemanticIndex,
    RubyTargetKind, RubyTargetSpec, SharedConstantsIndex, resolve_constant_reference,
    ruby_method_lookup_mode_matches,
};
use crate::graph::scope::{RubyScopeStack, ruby_type_body_declaration};
use crate::graph::syntax::{
    constant_hit_node, dynamic_dispatch_target_argument, is_bare_method_reference_identifier,
    is_dynamic_dispatch_method, node_text, ruby_call_is_same_owner, symbol_or_string_value,
};
use crate::syntax::ruby_parameter_binding_name_nodes;
use brokk_bifrost_core::analyzer::memo_attribution::MemoAttribution;
use brokk_bifrost_core::analyzer::model::Range;
use brokk_bifrost_core::analyzer::tree_walk::{TreeWalkAction, walk_tree_iterative};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::model::UsageHit;
use brokk_bifrost_core::analyzer::{
    BoundedDefinitionLookup, CodeUnit, CodeUnitIndex, Language, ProjectFile,
};
use brokk_bifrost_core::hash::HashSet;
use std::collections::BTreeSet;
use tree_sitter::Node;
pub struct RubyFileScan<'a, A: MemoAttribution> {
    pub index: &'a dyn CodeUnitIndex,
    pub semantic: &'a RubySemanticIndex<'a, A>,
    pub constants_by_identifier: &'a SharedConstantsIndex,
    pub support: &'a dyn BoundedDefinitionLookup,
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub line_starts: &'a [usize],
    pub visible_files: HashSet<ProjectFile>,
    pub spec: &'a RubyTargetSpec,
    pub hits: &'a mut BTreeSet<UsageHit>,
    pub unproven_hits: &'a mut BTreeSet<UsageHit>,
}

impl<A: MemoAttribution> RubyFileScan<'_, A> {
    pub fn scan(&mut self, root: Node<'_>) {
        let mut state = RubyWalkState {
            scan: self,
            locals: LocalInferenceEngine::new(LocalInferenceConfig::default()),
            scope: RubyScopeStack::default(),
        };
        walk_tree_iterative(
            root,
            &mut state,
            |node, state| state.enter(node),
            |state| state.exit(),
        );
    }
}

struct RubyWalkState<'a, 'b, A: MemoAttribution> {
    scan: &'a mut RubyFileScan<'b, A>,
    locals: LocalInferenceEngine<String>,
    scope: RubyScopeStack<LocalInferenceEngine<String>>,
}

impl<A: MemoAttribution> RubyWalkState<'_, '_, A> {
    fn enter(&mut self, node: Node<'_>) -> TreeWalkAction {
        if let Some(declaration) = ruby_type_body_declaration(node) {
            let owner = self.type_owner(declaration);
            self.scope
                .enter_type(owner, std::mem::take(&mut self.locals));
            return TreeWalkAction::DescendWithExit;
        }
        match node.kind() {
            "method" | "singleton_method" => {
                let locals = std::mem::take(&mut self.locals);
                self.seed_parameter_shadows(node);
                self.scope.enter_method(node, locals);
                return TreeWalkAction::DescendWithExit;
            }
            "singleton_class" => {
                let locals = std::mem::take(&mut self.locals);
                self.scope.enter_singleton_class(locals);
                return TreeWalkAction::DescendWithExit;
            }
            "block" | "do_block" => {
                self.locals.enter_scope();
                self.scope.enter_block();
                return TreeWalkAction::DescendWithExit;
            }
            "assignment" => self.seed_assignment(node),
            _ => {}
        }
        self.record_reference(node);
        TreeWalkAction::Descend
    }

    fn exit(&mut self) {
        match self.scope.exit().into_saved() {
            Some(enclosing) => self.locals = enclosing,
            None => self.locals.exit_scope(),
        }
    }

    fn type_owner(&self, node: Node<'_>) -> Option<String> {
        ruby_type_owner(
            self.scan.semantic,
            self.scan.file,
            &self.scan.visible_files,
            self.scope.lexical(),
            node,
            self.scan.source,
        )
    }

    fn record_reference(&mut self, node: Node<'_>) {
        match self.scan.spec.kind {
            RubyTargetKind::TypeOrConstant => self.record_constant_reference(node),
            RubyTargetKind::Method => self.record_method_reference(node),
            RubyTargetKind::Field(_) => self.record_field_reference(node),
        }
    }

    fn record_field_reference(&mut self, node: Node<'_>) {
        let Some(name) = ruby_variable_field_name(node, self.scan.source) else {
            return;
        };
        if name != self.scan.spec.member_name || self.is_target_field_declaration_site(node) {
            return;
        }
        let Some((owner, scope)) = ruby_field_reference_owner_and_scope(
            self.scope.lexical(),
            self.scope.method_mode(),
            node,
        ) else {
            return;
        };
        if self.field_reference_matches_target(&owner, scope) {
            self.record_hit(node);
        }
    }

    fn field_reference_matches_target(&self, owner: &str, scope: RubyFieldScope) -> bool {
        if self.scan.spec.kind != RubyTargetKind::Field(scope) {
            return false;
        }
        let Some(target_owner) = self.scan.spec.field_owner.as_deref() else {
            return false;
        };
        match scope {
            RubyFieldScope::ClassVariable => {
                let visible_files = self.scan.visible_files.iter().cloned().collect::<Vec<_>>();
                owner == target_owner
                    || self
                        .scan
                        .semantic
                        .forward_ancestor_lookup_order(self.scan.support, &visible_files, owner)
                        .iter()
                        .any(|ancestor| ancestor == target_owner)
            }
            RubyFieldScope::Instance | RubyFieldScope::SingletonClass => owner == target_owner,
        }
    }

    fn is_target_field_declaration_site(&self, node: Node<'_>) -> bool {
        let Some(parent) = node.parent() else {
            return false;
        };
        if !matches!(parent.kind(), "assignment" | "operator_assignment")
            || parent.child_by_field_name("left") != Some(node)
        {
            return false;
        }
        self.scan
            .index
            .ranges(&self.scan.spec.target)
            .iter()
            .any(|range| {
                range.start_byte == parent.start_byte() && range.end_byte == parent.end_byte()
            })
    }

    fn record_constant_reference(&mut self, node: Node<'_>) {
        let hit_node = |is_autoload_symbol| {
            if is_autoload_symbol {
                node
            } else {
                constant_hit_node(node)
            }
        };
        match resolve_constant_reference(
            self.scan.semantic,
            self.scan.file,
            &self.scan.visible_files,
            self.scope.lexical(),
            node,
            self.scan.source,
        ) {
            RubyConstantOutcome::Resolved(reference) => {
                if self.scan.semantic.target_matches_constant(&reference.unit) {
                    self.record_hit(hit_node(reference.is_autoload_symbol));
                }
            }
            // The load closure did not reach the declaration, which proves
            // neither a use nor an absence (#22088).
            RubyConstantOutcome::MayDenote {
                terminal,
                is_autoload_symbol,
            } => {
                let index = self
                    .scan
                    .constants_by_identifier
                    .get(|| self.scan.semantic.constants_by_identifier());
                if index
                    .get(&terminal)
                    .into_iter()
                    .flatten()
                    .any(|unit| self.scan.semantic.target_matches_constant(unit))
                {
                    self.record_unproven_hit(hit_node(is_autoload_symbol));
                }
            }
            RubyConstantOutcome::NoMatch => {}
        }
    }

    fn record_method_reference(&mut self, node: Node<'_>) {
        if node.kind() == "identifier" {
            self.record_bare_identifier_method_reference(node);
            return;
        }
        if node.kind() != "call" {
            return;
        }
        let Some(method) = node.child_by_field_name("method") else {
            return;
        };
        if is_dynamic_dispatch_method(method, self.scan.source) {
            if let Some((dispatched_member, dispatched_method)) =
                dynamic_dispatch_target_argument(node, self.scan.source)
            {
                if dispatched_member == self.scan.spec.member_name {
                    self.record_method_hit_for_call_receiver(
                        node,
                        dispatched_method,
                        ExplicitReceiverLookup::ReceiverOnly,
                    );
                    return;
                }
            } else {
                self.record_unproven_hit(method);
                return;
            }
        }
        if let Some(aliased_method) =
            alias_method_target_argument(node, self.scan.source, &self.scan.spec.member_name)
        {
            // A class-body `alias_method` acts on the instance method table even
            // though its implicit receiver is the class. A singleton-class body
            // keeps class-side mode for its method table.
            let mut receiver = self.enclosing_receiver().unwrap_or_else(|| ReceiverType {
                owner_fq_name: String::new(),
                mode: ReceiverMode::TopLevel,
            });
            if let Some(mode) = self.scope.receiver_context() {
                receiver.mode = mode;
            }
            self.record_bare_method_hit_for_receiver(&receiver, aliased_method, true);
            return;
        }
        if node_text(method, self.scan.source) != self.scan.spec.member_name {
            return;
        }
        self.record_method_hit_for_call_receiver(node, method, ExplicitReceiverLookup::Bare);
    }

    fn record_bare_identifier_method_reference(&mut self, node: Node<'_>) {
        let name = node_text(node, self.scan.source);
        if name != self.scan.spec.member_name
            || self.locals.is_shadowed(name)
            || !is_bare_method_reference_identifier(node)
        {
            return;
        }
        // A bare method-name reference resolves against the enclosing (implicit
        // self) receiver — a same-owner site.
        match self.enclosing_receiver() {
            Some(receiver) => self.record_bare_method_hit_for_receiver(&receiver, node, true),
            None => {
                self.record_unproven_hit(node);
            }
        }
    }

    fn record_bare_method_hit_for_receiver(
        &mut self,
        receiver: &ReceiverType,
        hit_node: Node<'_>,
        same_owner: bool,
    ) {
        let candidates = self.scan.semantic.resolve_bare_method_candidates(
            self.scan.support,
            &self.scan.visible_files,
            receiver,
            &self.scan.spec.member_name,
        );
        self.record_method_hit_from_candidates(&candidates, hit_node, same_owner);
    }

    fn record_explicit_receiver_method_hit(
        &mut self,
        receiver: &ReceiverType,
        hit_node: Node<'_>,
        same_owner: bool,
    ) {
        let candidates = self.scan.semantic.resolve_method_candidates(
            self.scan.support,
            &self.scan.visible_files,
            receiver,
            &self.scan.spec.member_name,
        );
        self.record_method_hit_from_candidates(&candidates, hit_node, same_owner);
    }

    fn record_method_hit_for_call_receiver(
        &mut self,
        call: Node<'_>,
        hit_node: Node<'_>,
        explicit_receiver_lookup: ExplicitReceiverLookup,
    ) {
        let receiver_node = call.child_by_field_name("receiver");
        // A `self.method` or implicit-self (bare) call is on the current instance
        // / own class — a same-owner site (#1014 facet B). An explicit variable /
        // constant receiver, even of the same type, is a different instance and
        // stays external.
        let same_owner = ruby_call_is_same_owner(call);
        let receiver = match receiver_node {
            Some(receiver) => self.receiver_type(receiver),
            None => self.enclosing_receiver(),
        };
        let Some(receiver) = receiver else {
            self.record_unproven_hit(hit_node);
            return;
        };
        match (receiver_node, explicit_receiver_lookup) {
            (Some(_), ExplicitReceiverLookup::ReceiverOnly) => {
                self.record_explicit_receiver_method_hit(&receiver, hit_node, same_owner);
            }
            _ => self.record_bare_method_hit_for_receiver(&receiver, hit_node, same_owner),
        }
    }

    fn record_method_hit_from_candidates(
        &mut self,
        candidates: &[CodeUnit],
        hit_node: Node<'_>,
        same_owner: bool,
    ) {
        if candidates.iter().any(|candidate| {
            candidate == &self.scan.spec.target
                || candidate.fq_name() == self.scan.spec.target.fq_name()
        }) {
            if same_owner {
                self.record_self_receiver_hit(hit_node);
            } else {
                self.record_hit(hit_node);
            }
        } else if candidates.is_empty() {
            self.record_unproven_hit(hit_node);
        }
    }

    fn receiver_type(&self, node: Node<'_>) -> Option<ReceiverType> {
        ruby_receiver_type(
            self.scan.semantic,
            self.scan.file,
            &self.scan.visible_files,
            self.scope.lexical(),
            &self.locals,
            self.scope.method_mode(),
            node,
            self.scan.source,
        )
    }

    fn enclosing_receiver(&self) -> Option<ReceiverType> {
        ruby_enclosing_receiver(self.scope.lexical(), self.scope.method_mode())
    }

    fn seed_assignment(&mut self, node: Node<'_>) {
        ruby_seed_assignment(
            self.scan.semantic,
            self.scan.file,
            &self.scan.visible_files,
            self.scope.lexical(),
            self.scope.method_mode(),
            &mut self.locals,
            node,
            self.scan.source,
        );
    }

    fn seed_parameter_shadows(&mut self, node: Node<'_>) {
        ruby_seed_parameter_shadows(&mut self.locals, node, self.scan.source);
    }

    fn record_hit(&mut self, node: Node<'_>) {
        record_usage_hit(
            self.scan.index,
            self.scan.file,
            self.scan.source,
            self.scan.line_starts,
            self.scan.hits,
            node,
        );
    }

    fn record_self_receiver_hit(&mut self, node: Node<'_>) {
        record_self_receiver_usage_hit(
            self.scan.index,
            self.scan.file,
            self.scan.source,
            self.scan.line_starts,
            self.scan.hits,
            node,
        );
    }

    fn record_unproven_hit(&mut self, node: Node<'_>) {
        record_unproven_usage_hit(
            self.scan.index,
            self.scan.file,
            self.scan.source,
            self.scan.line_starts,
            self.scan.unproven_hits,
            node,
        );
    }
}

fn alias_method_target_argument<'tree>(
    node: Node<'tree>,
    source: &str,
    member: &str,
) -> Option<Node<'tree>> {
    let method = node.child_by_field_name("method")?;
    if node_text(method, source) != "alias_method" {
        return None;
    }
    let arguments = node.child_by_field_name("arguments")?;
    let mut cursor = arguments.walk();
    let mut args = arguments.named_children(&mut cursor);
    args.next()?;
    let target_argument = args.next()?;
    symbol_or_string_value(target_argument, source)
        .is_some_and(|value| value == member)
        .then_some(target_argument)
}

pub fn language_for_file(file: &ProjectFile) -> Language {
    brokk_bifrost_core::analyzer::common::language_for_file(file)
}

pub fn first_precise(bindings: &LocalInferenceEngine<String>, symbol: &str) -> Option<String> {
    brokk_bifrost_core::analyzer::usages::inverted_edges::first_precise(bindings, symbol)
}

pub fn ruby_type_owner<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    lexical_stack: &[String],
    node: Node<'_>,
    source: &str,
) -> Option<String> {
    let name = node.child_by_field_name("name")?;
    semantic
        .resolve_constant(file, visible_files, lexical_stack, name, source)
        .filter(|unit| unit.is_class() || unit.is_module())
        .map(|unit| unit.fq_name())
        .or_else(|| {
            let mut segments = lexical_stack.to_vec();
            segments.extend(extract_name_segments(name, source));
            (!segments.is_empty()).then(|| segments.join("$"))
        })
}

#[allow(clippy::too_many_arguments)]
pub fn ruby_receiver_type<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    lexical_stack: &[String],
    locals: &LocalInferenceEngine<String>,
    method_mode: Option<ReceiverMode>,
    node: Node<'_>,
    source: &str,
) -> Option<ReceiverType> {
    let mut current = node;
    let mut methods = Vec::new();
    while current.kind() == "call" {
        methods.push(node_text(current.child_by_field_name("method")?, source));
        match current.child_by_field_name("receiver") {
            Some(receiver) => current = receiver,
            // A call without a receiver (`new(path)`, `build(x).run`) is sent
            // to the enclosing `self`, like a bare identifier call below.
            None => {
                let mut receiver = ruby_enclosing_receiver(lexical_stack, method_mode)?;
                let innermost = methods.pop()?;
                if innermost == "new" {
                    if receiver.mode != ReceiverMode::Class {
                        return None;
                    }
                    receiver.mode = ReceiverMode::Instance;
                } else {
                    receiver = ruby_method_return_receiver_type(
                        semantic,
                        visible_files,
                        &receiver,
                        innermost,
                    )?;
                }
                return ruby_apply_receiver_methods(semantic, visible_files, receiver, methods);
            }
        }
    }
    let receiver = match current.kind() {
        "constant" | "scope_resolution" => {
            let unit =
                semantic.resolve_constant(file, visible_files, lexical_stack, current, source)?;
            (unit.is_class() || unit.is_module()).then(|| ReceiverType {
                owner_fq_name: unit.fq_name(),
                mode: ReceiverMode::Class,
            })
        }
        "identifier" => {
            let name = node_text(current, source);
            if let Some(owner_fq_name) = first_precise(locals, name) {
                Some(ReceiverType {
                    owner_fq_name,
                    mode: ReceiverMode::Instance,
                })
            } else if locals.is_shadowed(name) {
                // An unknown local is not an implicit-self method call.
                None
            } else {
                let enclosing = ruby_enclosing_receiver(lexical_stack, method_mode)?;
                ruby_method_return_receiver_type(semantic, visible_files, &enclosing, name)
            }
        }
        "self" => ruby_enclosing_receiver(lexical_stack, method_mode),
        _ => None,
    }?;
    ruby_apply_receiver_methods(semantic, visible_files, receiver, methods)
}

/// Apply a call chain's methods, innermost last in `methods`, to the type of
/// the chain's receiver.
fn ruby_apply_receiver_methods<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    visible_files: &HashSet<ProjectFile>,
    mut receiver: ReceiverType,
    methods: Vec<&str>,
) -> Option<ReceiverType> {
    for method in methods.into_iter().rev() {
        if method == "new" {
            if receiver.mode != ReceiverMode::Class {
                return None;
            }
            receiver.mode = ReceiverMode::Instance;
        } else {
            receiver =
                ruby_factory_return_receiver_type(semantic, visible_files, &receiver, method)?;
        }
    }
    Some(receiver)
}

fn ruby_factory_return_receiver_type<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    visible_files: &HashSet<ProjectFile>,
    class: &ReceiverType,
    method_name: &str,
) -> Option<ReceiverType> {
    if class.mode != ReceiverMode::Class {
        return None;
    }
    ruby_method_return_receiver_type(semantic, visible_files, class, method_name)
}

/// Type a call whose receiver is `receiver` and whose method is `method_name` by
/// the method's inferred return instance (e.g. a factory method returning
/// `Foo.new`). Works for both class receivers (`Klass.make.x`) and the enclosing
/// instance receiver of a bare call (`get_foo.x`).
fn ruby_method_return_receiver_type<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    visible_files: &HashSet<ProjectFile>,
    receiver: &ReceiverType,
    method_name: &str,
) -> Option<ReceiverType> {
    // The callback keeps the borrowed request-local definition lookup scoped to
    // the synchronous resolution that actually needs it. The diagnostics pass
    // builds a `RubySemanticIndex` but never reaches this path.
    let mut candidates = Vec::new();
    (semantic.graph.definitions)(&mut |support| {
        candidates =
            semantic.resolve_method_candidates(support, visible_files, receiver, method_name);
    });
    candidates.into_iter().find_map(|candidate| {
        ruby_infer_method_return_instance_owner(semantic, candidate, receiver.owner_fq_name.clone())
            .map(|owner_fq_name| ReceiverType {
                owner_fq_name,
                mode: ReceiverMode::Instance,
            })
    })
}

fn ruby_infer_method_return_instance_owner<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    method_unit: CodeUnit,
    invocation_owner_fq_name: String,
) -> Option<String> {
    let start = FactoryInferenceFrame {
        method: method_unit,
        invocation_owner_fq_name,
    };
    let start_key = start.key();
    semantic.factory_return(start_key, || {
        let mut stack = vec![start];
        let mut visited = HashSet::default();
        while let Some(frame) = stack.pop() {
            if !visited.insert(frame.key()) {
                continue;
            }
            match ruby_factory_method_outcome(semantic, &frame) {
                FactoryMethodOutcome::Owner(owner) => return Some(owner),
                FactoryMethodOutcome::Chain(next) => stack.extend(next.into_iter().rev()),
                FactoryMethodOutcome::Unknown => {}
            }
        }
        None
    })
}

impl FactoryInferenceFrame {
    fn key(&self) -> FactoryInferenceKey {
        FactoryInferenceKey {
            method: self.method.clone(),
            invocation_owner_fq_name: self.invocation_owner_fq_name.clone(),
        }
    }
}

fn ruby_factory_method_outcome<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    frame: &FactoryInferenceFrame,
) -> FactoryMethodOutcome {
    let Some(owner) = semantic.graph.index.parent_of(&frame.method) else {
        return FactoryMethodOutcome::Unknown;
    };
    let Ok(source) = semantic
        .graph
        .index
        .project()
        .read_source(frame.method.source())
    else {
        return FactoryMethodOutcome::Unknown;
    };
    let Some(tree) = parse_ruby_tree(&source) else {
        return FactoryMethodOutcome::Unknown;
    };
    let ranges = semantic.graph.index.ranges(&frame.method);
    let Some(node) = ruby_method_node_for_ranges(tree.root_node(), &ranges) else {
        return FactoryMethodOutcome::Unknown;
    };
    let Some(expression) = ruby_tail_expression(node) else {
        return FactoryMethodOutcome::Unknown;
    };
    let expression = if expression.kind() == "assignment" {
        let Some(right) = expression.child_by_field_name("right") else {
            return FactoryMethodOutcome::Unknown;
        };
        right
    } else {
        expression
    };
    if expression.kind() == "identifier"
        && node_text(expression, &source) == "new"
        && !ruby_method_declares_local(node, "new", &source)
        && ruby_method_lookup_mode_matches(
            semantic.ruby,
            &frame.method,
            RubyMethodLookupMode::SingletonMethod,
        )
    {
        return ruby_bare_new_outcome(semantic, frame);
    }
    if expression.kind() != "call"
        || expression
            .child_by_field_name("method")
            .is_none_or(|method| node_text(method, &source) != "new")
    {
        return FactoryMethodOutcome::Unknown;
    }
    if expression.child_by_field_name("receiver").is_none()
        && ruby_method_lookup_mode_matches(
            semantic.ruby,
            &frame.method,
            RubyMethodLookupMode::SingletonMethod,
        )
    {
        return ruby_bare_new_outcome(semantic, frame);
    }
    let Some(receiver) = expression.child_by_field_name("receiver") else {
        return FactoryMethodOutcome::Unknown;
    };
    ruby_factory_new_receiver_outcome(
        semantic,
        frame.method.source(),
        &source,
        &owner.fq_name(),
        &frame.invocation_owner_fq_name,
        receiver,
    )
}

fn ruby_bare_new_outcome<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    frame: &FactoryInferenceFrame,
) -> FactoryMethodOutcome {
    let Some(overrides) = ruby_factory_method_frames(
        semantic,
        frame.method.source(),
        &frame.invocation_owner_fq_name,
        "new",
    ) else {
        return FactoryMethodOutcome::Unknown;
    };
    if overrides.is_empty() {
        return FactoryMethodOutcome::Owner(frame.invocation_owner_fq_name.clone());
    }
    FactoryMethodOutcome::Chain(overrides)
}

fn ruby_factory_method_frames<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    owner_fq_name: &str,
    method_name: &str,
) -> Option<Vec<FactoryInferenceFrame>> {
    // The inferred return type is memoized and typed receivers build on it,
    // so it needs the method file's whole closure: a file behind an unindexed
    // require target can redefine the factory.
    let visible_files = semantic.visible_files_from(file)?.whole()?;
    let receiver = ReceiverType {
        owner_fq_name: owner_fq_name.to_string(),
        mode: ReceiverMode::Class,
    };
    let mut candidates = Vec::new();
    (semantic.graph.definitions)(&mut |support| {
        candidates =
            semantic.resolve_method_candidates(support, &visible_files, &receiver, method_name);
    });
    Some(
        candidates
            .into_iter()
            .map(|method| FactoryInferenceFrame {
                method,
                invocation_owner_fq_name: owner_fq_name.to_string(),
            })
            .collect(),
    )
}

fn ruby_method_declares_local(method: Node<'_>, name: &str, source: &str) -> bool {
    if method
        .child_by_field_name("parameters")
        .is_some_and(|parameters| {
            let mut cursor = parameters.walk();
            parameters
                .named_children(&mut cursor)
                .any(|parameter| ruby_parameter_declares_name(parameter, name, source))
        })
    {
        return true;
    }
    let mut stack: Vec<_> = method.child_by_field_name("body").into_iter().collect();
    while let Some(node) = stack.pop() {
        if matches!(node.kind(), "assignment" | "operator_assignment")
            && node
                .child_by_field_name("left")
                .is_some_and(|left| ruby_assignment_declares_name(left, name, source))
        {
            return true;
        }
        if node.id() != method.id()
            && matches!(
                node.kind(),
                "method" | "singleton_method" | "class" | "module" | "singleton_class"
            )
        {
            continue;
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
    false
}

fn ruby_parameter_declares_name(node: Node<'_>, name: &str, source: &str) -> bool {
    ruby_parameter_binding_name_nodes(node, || true)
        .expect("unbounded Ruby parameter binding walk cannot stop")
        .into_iter()
        .any(|binding| node_text(binding, source) == name)
}

fn ruby_assignment_declares_name(node: Node<'_>, name: &str, source: &str) -> bool {
    let mut stack = vec![node];
    while let Some(current) = stack.pop() {
        match current.kind() {
            "identifier" if node_text(current, source) == name => return true,
            "left_assignment_list" | "destructured_left_assignment" | "rest_assignment" => {
                let mut cursor = current.walk();
                stack.extend(current.named_children(&mut cursor));
            }
            _ => {}
        }
    }
    false
}

pub fn ruby_method_node_for_ranges<'tree>(
    root: Node<'tree>,
    ranges: &[Range],
) -> Option<Node<'tree>> {
    let mut stack = vec![root];
    while let Some(node) = stack.pop() {
        if ranges
            .iter()
            .any(|range| range.start_byte == node.start_byte() && range.end_byte == node.end_byte())
            && matches!(node.kind(), "method" | "singleton_method")
        {
            return Some(node);
        }
        brokk_bifrost_core::analyzer::tree_walk::push_named_children_reversed(node, &mut stack);
    }
    None
}

fn ruby_factory_new_receiver_outcome<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    source: &str,
    owner_fq_name: &str,
    invocation_owner_fq_name: &str,
    receiver: Node<'_>,
) -> FactoryMethodOutcome {
    let lexical_stack = ruby_lexical_stack_for_owner(owner_fq_name);
    if let Some(owner) = ruby_factory_class_receiver_owner(
        semantic,
        file,
        source,
        &lexical_stack,
        invocation_owner_fq_name,
        receiver,
    ) {
        return FactoryMethodOutcome::Owner(owner);
    }
    // The receiver may itself return an instance. Applying `new` to that
    // instance requires another dispatch; its return type is not the result
    // of this outer call. Leave that composition unproven.
    FactoryMethodOutcome::Unknown
}

fn ruby_factory_class_receiver_owner<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    source: &str,
    lexical_stack: &[String],
    invocation_owner_fq_name: &str,
    receiver: Node<'_>,
) -> Option<String> {
    match receiver.kind() {
        "self" => Some(invocation_owner_fq_name.to_string()),
        "constant" | "scope_resolution" => {
            // As in `ruby_factory_method_frames`: a partial closure can hide
            // a nearer declaration of the constructed constant.
            let visible_files = semantic.visible_files_from(file)?.whole()?;
            semantic
                .resolve_constant(file, &visible_files, lexical_stack, receiver, source)
                .filter(|unit| unit.is_class() || unit.is_module())
                .map(|unit| unit.fq_name())
        }
        _ => None,
    }
}

fn ruby_tail_expression(node: Node<'_>) -> Option<Node<'_>> {
    let body = node.child_by_field_name("body")?;
    let mut cursor = body.walk();
    body.named_children(&mut cursor)
        .filter(|child| !child.is_extra())
        .last()
}

fn ruby_lexical_stack_for_owner(owner_fq_name: &str) -> Vec<String> {
    let segments: Vec<_> = owner_fq_name
        // fqname-M4: builds the ruby lexical-scope stack from a `&str` owner fq-name (no CodeUnit/fq at this call site)
        .split('$')
        .filter(|segment| !segment.is_empty())
        .collect();
    (1..=segments.len())
        .map(|end| segments[..end].join("$"))
        .collect()
}

pub fn ruby_enclosing_receiver(
    lexical_stack: &[String],
    method_mode: Option<ReceiverMode>,
) -> Option<ReceiverType> {
    if lexical_stack.is_empty() {
        return Some(ReceiverType {
            owner_fq_name: String::new(),
            mode: ReceiverMode::TopLevel,
        });
    }

    let owner_fq_name = lexical_stack.last()?.clone();
    let mode = method_mode.unwrap_or(ReceiverMode::Class);
    Some(ReceiverType {
        owner_fq_name,
        mode,
    })
}

pub fn ruby_field_reference_owner_and_scope(
    lexical_stack: &[String],
    method_mode: Option<ReceiverMode>,
    node: Node<'_>,
) -> Option<(String, RubyFieldScope)> {
    match node.kind() {
        "class_variable" => lexical_stack
            .last()
            .cloned()
            .map(|owner| (owner, RubyFieldScope::ClassVariable)),
        "instance_variable" => {
            let owner = lexical_stack.last()?.clone();
            let scope = match method_mode {
                Some(ReceiverMode::Instance) => RubyFieldScope::Instance,
                Some(ReceiverMode::Class | ReceiverMode::TopLevel) | None => {
                    RubyFieldScope::SingletonClass
                }
            };
            Some((owner, scope))
        }
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub fn ruby_seed_assignment<A: MemoAttribution>(
    semantic: &RubySemanticIndex<'_, A>,
    file: &ProjectFile,
    visible_files: &HashSet<ProjectFile>,
    lexical_stack: &[String],
    method_mode: Option<ReceiverMode>,
    locals: &mut LocalInferenceEngine<String>,
    node: Node<'_>,
    source: &str,
) {
    let Some(left) = node.child_by_field_name("left") else {
        return;
    };
    if left.kind() != "identifier" {
        return;
    }
    let name = node_text(left, source);
    if name.is_empty() {
        return;
    }
    let resolved = node
        .child_by_field_name("right")
        .and_then(|right| {
            ruby_receiver_type(
                semantic,
                file,
                visible_files,
                lexical_stack,
                locals,
                method_mode,
                right,
                source,
            )
        })
        .filter(|receiver| receiver.mode == ReceiverMode::Instance)
        .map(|receiver| receiver.owner_fq_name);
    match resolved {
        Some(owner) => locals.seed_symbol(name.to_string(), owner),
        None => locals.declare_shadow(name.to_string()),
    }
}

pub fn ruby_seed_parameter_shadows(
    locals: &mut LocalInferenceEngine<String>,
    node: Node<'_>,
    source: &str,
) {
    if let Some(parameters) = node.child_by_field_name("parameters") {
        let names = ruby_parameter_binding_name_nodes(parameters, || true)
            .expect("unbounded Ruby parameter binding walk cannot stop");
        for binding in names {
            let name = node_text(binding, source);
            if !name.is_empty() {
                locals.declare_shadow(name.to_string());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deeply_nested_destructuring_binding_grammar() {
        // Both parameter and assignment containers carry binding names, while
        // sibling names do not have to match the selected binding.
        let depth = 256;
        for source in [
            format!(
                "def self.build({}new, other{}); new; end",
                "(".repeat(depth),
                ")".repeat(depth)
            ),
            format!(
                "def self.build; {}new, other{} = values; new; end",
                "(".repeat(depth),
                ")".repeat(depth)
            ),
        ] {
            let tree = parse_ruby_tree(&source).expect("Ruby parser");
            assert!(!tree.root_node().has_error(), "nested binding grammar");
            let method = tree.root_node().named_child(0).expect("method");
            assert!(ruby_method_declares_local(method, "new", &source));
            assert!(!ruby_method_declares_local(method, "missing", &source));
        }
    }
}
