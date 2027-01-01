//! Forward per-file scan for the Kotlin query path.
//!
//! Walks one Kotlin file top to bottom looking for references to a single target
//! ([`super::resolver::TargetSpec`]), recording each one it can prove. The walk is
//! iterative (`walk_tree_iterative`) rather than recursive, per the repository's
//! stack-safety rule for graph tree walks, and it descends with a
//! `LocalInferenceEngine` so a binding's type is already known by the time a
//! reference below it is reached.
//!
//! There is one arm per [`TargetKind`]: a written type, a constructor call, a
//! function reference (a call, a callable reference, or a declaration that
//! overrides it), and a property reference (a member access, a bare name, an
//! enum entry, or the left-hand side of a write). Each arm records only what it
//! can prove; a reference whose receiver type could not be established goes to
//! the unproven channel rather than being guessed into the proven set or dropped.

use super::KotlinGraphSource;
use super::inverted::kotlin_constructor_metadata_accepts_arity;
use crate::graph_hits::UsageTypeResolution;
use crate::kotlin::graph::resolver::{
    KotlinNameResolver, KotlinResolutionCtx, ReceiverTargetMatch, TargetKind, TargetSpec,
    binding_type_fq_name, kotlin_callable_arities, nearest_enclosing_member_unit,
    receiver_is_same_owner, receiver_matches_target, receiver_type_fq_name, type_unit,
};
use crate::kotlin::graph::{
    hits, kotlin_constructed_type_components, kotlin_navigation_receiver_identifier,
    kotlin_outer_user_type_segments, visit_resolved_type_name_prefixes,
};
use crate::kotlin::syntax::{
    kotlin_call_arity, kotlin_call_with_callee, kotlin_callee, kotlin_class_literal_type,
    kotlin_class_literal_type_segments, kotlin_constructed_type_name_nodes,
    kotlin_declared_type_parameter_names, kotlin_import_header_segments,
    kotlin_is_declaration_name, kotlin_is_navigation_kind, kotlin_named_argument_label,
    kotlin_navigation_member, kotlin_navigation_receiver, kotlin_value_declaration_name,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{
    TreeWalkAction, first_named_child_of_kind, walk_tree_iterative,
};
use brokk_bifrost_core::analyzer::usages::accumulator::UsageAccumulator;
use brokk_bifrost_core::analyzer::usages::common::node_text;
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use std::ops::ControlFlow;
use tree_sitter::Node;

/// Node kinds that open a Kotlin binding scope.
///
/// `class_body` is listed separately from the rest by callers that need to know
/// where the class scope began (a bare property reference is shadowed by a local
/// only when the local is declared inside the same class scope), so it stays in
/// this list and is also tested for directly.
const SCOPE_NODES: &[&str] = &[
    "class_body",
    "function_declaration",
    "function_body",
    "anonymous_initializer",
    "lambda_literal",
    "control_structure_body",
    "when_entry",
    "for_statement",
    "catch_block",
    "secondary_constructor",
];

pub struct ScanCtx<'a> {
    pub graph: &'a KotlinGraphSource<'a>,
    pub file: &'a ProjectFile,
    pub source: &'a str,
    pub line_starts: &'a [usize],
    pub spec: &'a TargetSpec,
    pub names: &'a KotlinNameResolver<'a>,
    pub usages: &'a mut UsageAccumulator,
    uncertain_recursive_reference: bool,
    pub enclosing_cache: HashMap<(usize, usize), hits::EnclosingContext>,
    /// Value bindings visible at the node being visited, and what type each one
    /// has when the scan could establish it.
    ///
    /// Separate from the type-parameter stack because Kotlin has separate
    /// namespaces for types and values; see [`TypeParameterScopes`].
    pub bindings: LocalInferenceEngine<String>,
    /// Whether a receiver of a given type reaches the target. Asked once per
    /// distinct receiver type rather than once per reference.
    pub receiver_match_cache: HashMap<String, ReceiverTargetMatch>,
    /// The type each declaration declares, resolved in its own file's scope.
    /// A chain expression asks this of the same callee once per link.
    pub declared_type_cache: HashMap<CodeUnit, Option<String>>,
    /// Scope depth at which the innermost enclosing class body was entered, so a
    /// bare property reference can tell a local that shadows it from a local
    /// declared outside the class entirely.
    pub class_scope_depths: Vec<usize>,
    /// Which scope kinds each open frame opened, so the walk's exit callback
    /// unwinds exactly what its matching enter pushed.
    pending_exits: Vec<ScopeExit>,
    constructor_competitors: HashMap<usize, bool>,
    callable_competitors: HashMap<(usize, Option<usize>), bool>,
    global_competitors: HashMap<(Option<usize>, bool), bool>,
    named_declarations: Option<Vec<CodeUnit>>,
    ancestor_cache: HashMap<String, Option<Vec<String>>>,
}

struct ScopeExit {
    values: bool,
    class_scope: bool,
    type_parameters: bool,
}

/// The query path's half of the shared receiver-typing contract.
///
/// Everything the resolver asks for is already here; the only method with real
/// content is [`KotlinResolutionCtx::enclosing_owner_fq_names`], which a query
/// answers through `IAnalyzer::enclosing_code_unit` because it has to attribute
/// each hit to a caller anyway. The inverted builder answers the same question
/// from the `ClassRangeIndex` it already holds.
impl KotlinResolutionCtx for ScanCtx<'_> {
    fn graph(&self) -> &KotlinGraphSource<'_> {
        self.graph
    }

    fn source(&self) -> &str {
        self.source
    }

    fn bindings(&self) -> &LocalInferenceEngine<String> {
        &self.bindings
    }

    fn resolve_type_components(&self, components: &[String], byte: usize) -> Option<String> {
        self.names.resolve_type_components(components, byte)
    }

    fn resolve_callable_components(&self, components: &[String], byte: usize) -> Option<String> {
        self.names.resolve_callable_components(components, byte)
    }

    fn enclosing_owner_fq_names(&mut self, node: Node<'_>) -> Vec<String> {
        let mut owners = Vec::new();
        let mut current = hits::enclosing_context(node, self).enclosing;
        while let Some(unit) = current {
            if unit.is_class() {
                owners.push(unit.fq_name());
            }
            current = self.graph.index.parent_of(&unit);
        }
        owners
    }

    fn declared_type_cache(&mut self) -> &mut HashMap<CodeUnit, Option<String>> {
        &mut self.declared_type_cache
    }
}

/// The parse-free scan body behind the query path.
///
/// The caller prepares source, line starts, and the parsed tree once per file
/// and replays only this resolution pass when its relational frontier
/// discovers a new dependency layer, so a replay costs resolution work rather
/// than a reparse. Returns whether an unresolved explicit callable reference
/// inside the target itself could not be represented as a usage hit.
#[allow(clippy::too_many_arguments)]
pub fn scan_parsed_file(
    graph: &KotlinGraphSource<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    source: &str,
    line_starts: &[usize],
    root: Node<'_>,
    spec: &TargetSpec,
    usages: &mut UsageAccumulator,
) -> bool {
    if usages.limit_reached() {
        return false;
    }
    let names = KotlinNameResolver::new(graph, token, file, root, source);
    let mut type_parameters: TypeParameterScopes = Vec::new();
    let mut ctx = ScanCtx {
        graph,
        file,
        source,
        line_starts,
        spec,
        names: &names,
        usages,
        uncertain_recursive_reference: false,
        enclosing_cache: HashMap::default(),
        bindings: LocalInferenceEngine::new(LocalInferenceConfig::default()),
        receiver_match_cache: HashMap::default(),
        declared_type_cache: HashMap::default(),
        class_scope_depths: Vec::new(),
        pending_exits: Vec::new(),
        constructor_competitors: HashMap::default(),
        callable_competitors: HashMap::default(),
        global_competitors: HashMap::default(),
        named_declarations: None,
        ancestor_cache: HashMap::default(),
    };
    walk(root, token, &mut ctx, &mut type_parameters);
    ctx.uncertain_recursive_reference
}

/// Type-parameter names in scope, innermost frame last.
///
/// Tracked *separately* from the value bindings in [`ScanCtx`] because Kotlin
/// has separate namespaces for types and values. `val Base = 1` shadows the
/// class `Base` where a value is expected (`Base.length` reads the string's
/// property) but not where a type is expected (`val x: Base` is still the
/// class); `class Box<Base>` does exactly the reverse. Collapsing the two into
/// the single shadow map the one-namespace languages use would make each wrong
/// in the other's positions.
type TypeParameterScopes = Vec<Vec<String>>;

fn type_parameter_in_scope(scopes: &TypeParameterScopes, name: &str) -> bool {
    scopes
        .iter()
        .any(|frame| frame.iter().any(|declared| declared == name))
}

fn walk(
    root: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
    type_parameters: &mut TypeParameterScopes,
) {
    let mut state = (ctx, type_parameters);
    walk_tree_iterative(
        root,
        &mut state,
        |node, (ctx, type_parameters)| {
            if ctx.usages.limit_reached() {
                return TreeWalkAction::Stop;
            }
            let enters_value_scope = SCOPE_NODES.contains(&node.kind());
            let enters_class_scope = enters_value_scope && node.kind() == "class_body";
            let declared_type_parameters = kotlin_declared_type_parameter_names(node, ctx.source);
            let enters_type_scope = !declared_type_parameters.is_empty();
            if enters_value_scope {
                ctx.bindings.enter_scope();
                if enters_class_scope {
                    // Remembered so a bare property reference can tell a local
                    // that shadows it from one declared outside the class.
                    ctx.class_scope_depths.push(ctx.bindings.scope_depth());
                }
            }
            if enters_type_scope {
                type_parameters.push(declared_type_parameters);
            }
            seed_value_declarations(node, token, ctx);
            record_reference(node, token, ctx, type_parameters);

            if enters_value_scope || enters_type_scope {
                // The exit callback cannot see which of the three it is
                // unwinding, so it is recorded on the frame itself.
                ctx.pending_exits.push(ScopeExit {
                    values: enters_value_scope,
                    class_scope: enters_class_scope,
                    type_parameters: enters_type_scope,
                });
                TreeWalkAction::DescendWithExit
            } else {
                TreeWalkAction::Descend
            }
        },
        |(ctx, type_parameters)| {
            let Some(exit) = ctx.pending_exits.pop() else {
                return;
            };
            if exit.values {
                ctx.bindings.exit_scope();
            }
            if exit.class_scope {
                ctx.class_scope_depths.pop();
            }
            if exit.type_parameters {
                type_parameters.pop();
            }
        },
    );
}

/// Record what each value declaration introduces: its type when the scan can
/// establish one, otherwise a *shadow* — a binding of unknown type.
///
/// Both halves matter. The type is what receiver typing reads, so `val b: Base`
/// makes `b.greet()` a proven call. The shadow is what keeps a local from being
/// misread as the class it hides: a local `val Registry = "text"` shadows the
/// object `Registry` in value positions, so a later `Registry.length` is not a
/// reference to the object.
fn seed_value_declarations(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name) = kotlin_value_declaration_name(node, ctx.source) else {
        return;
    };
    let target = binding_type_fq_name(node, token, ctx);
    ctx.bindings.seed_or_shadow(name, target);
}

/// The type a binding has: the type it writes, or the type its initializer
/// proves.
fn record_reference(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
    types: &TypeParameterScopes,
) {
    if let Some(member) = super::explicit_callable_member(node) {
        let name = crate::kotlin::declarations::kotlin_identifier_text(member, ctx.source);
        if ctx
            .names
            .callable_reference_names(name)
            .any(|candidate| candidate == ctx.spec.member_name)
        {
            // HitRecorder excludes the target as its own caller. Preserve the
            // uncertainty without counting a possible recursive reference.
            if hits::enclosing_context(member, ctx).enclosing.as_ref() == Some(&ctx.spec.target) {
                ctx.uncertain_recursive_reference = true;
            } else {
                hits::push_unproven_hit(member, ctx);
            }
        }
        return;
    }
    match ctx.spec.kind {
        TargetKind::Type => record_type_reference(node, ctx, types),
        TargetKind::Constructor => record_constructor_reference(node, ctx),
        TargetKind::Function => record_function_reference(node, token, ctx),
        TargetKind::Property => record_property_reference(node, token, ctx),
    }
}

// ---------------------------------------------------------------------------
// Callables
// ---------------------------------------------------------------------------

/// Record a reference to a constructor: `Base(1)`, a fully-qualified
/// `lib.Base(1)`, or a superclass constructor call in a supertype list.
///
/// A Kotlin class with no primary-constructor parameters has no constructor unit
/// at all, so a constructor target always takes at least one parameter and
/// `Base()` on such a class names the *class*, not a constructor.
fn record_constructor_reference(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let (callee, arity) = match node.kind() {
        // `class D : Base(1)` calls the superclass constructor. The same token
        // is also a type reference, which a type query reports separately.
        "constructor_invocation" => {
            let Some(callee) = kotlin_callee(node) else {
                return;
            };
            (callee, kotlin_call_arity(node))
        }
        "call_expression" => {
            let Some(callee) = kotlin_callee(node) else {
                return;
            };
            (callee, kotlin_call_arity(node))
        }
        _ => return,
    };
    if !ctx.spec.accepts_arity(arity) {
        return;
    }
    let Some(owner) = ctx.spec.owner.as_ref().map(CodeUnit::fq_name) else {
        return;
    };
    let Some((token, components)) = constructed_type_components(callee, ctx) else {
        return;
    };
    let resolution = ctx
        .names
        .resolve_type_resolution(&components, token.start_byte());
    // The owner competes with another class of the same spelling, so the call
    // may construct either: unproven evidence, never a proven hit (#23556).
    // Two things rule it out, as in the edge scan: a local or parameter named
    // like a dotted callee's leading segment makes it a member call on that
    // value, and a target without constructor metadata is an ordinary member.
    if let UsageTypeResolution::Ambiguous(candidates) = &resolution {
        if candidates.iter().any(|unit| unit.fq_name() == owner)
            && kotlin_constructor_metadata_accepts_arity(
                ctx.graph.index.signature_metadata(&ctx.spec.target),
                arity,
            )
        {
            hits::push_unproven_hit(token, ctx);
        }
        return;
    }
    if resolution
        .into_unique()
        .is_some_and(|unit| unit.fq_name() == owner)
    {
        // Zero-parameter primary constructors need not have an indexed unit;
        // they cannot coexist with another known zero-parameter constructor.
        let known_zero_parameters = ctx.spec.callable_arities.as_ref().is_some_and(|arities| {
            !arities.is_empty()
                && arities
                    .iter()
                    .all(|arity| arity.total() == 0 && !arity.is_repeated())
        });
        let competing = (arity == 0 && !known_zero_parameters)
            || *ctx.constructor_competitors.entry(arity).or_insert_with(|| {
                let Some(owner) = ctx.spec.owner.as_ref() else {
                    return true;
                };
                ctx.graph
                    .structural_members(owner.fq(), &ctx.spec.member_name)
                    .iter()
                    .filter(|candidate| {
                        let metadata = ctx.graph.index.signature_metadata(candidate);
                        candidate.is_function()
                            && (metadata.is_empty()
                                || metadata.iter().any(|entry| entry.callable_is_constructor()))
                            && (*candidate != &ctx.spec.target
                                && (candidate.signature().is_none()
                                    || candidate.signature() != ctx.spec.target.signature()))
                    })
                    .any(|candidate| {
                        let arities = kotlin_callable_arities(ctx.graph, candidate);
                        arities.is_empty()
                            || arities.iter().any(|candidate| candidate.accepts(arity))
                    })
            });
        if competing {
            hits::push_unproven_hit(token, ctx);
        } else {
            hits::push_hit(token, ctx);
        }
    }
}

/// The token and spelled name of the type a callee constructs, for the shapes a
/// constructor call can take.
fn constructed_type_components<'tree>(
    callee: Node<'tree>,
    ctx: &ScanCtx<'_>,
) -> Option<(Node<'tree>, Vec<String>)> {
    let (terminal, segments) = kotlin_constructed_type_name_nodes(callee)?;
    // A dotted callee names a type only under the same rule as the edge scan:
    // `.` links and no local value at its head, else it is a member call.
    let components = if kotlin_is_navigation_kind(callee.kind()) {
        crate::kotlin::graph::resolver::kotlin_qualifier_navigation_components(
            callee,
            ctx.source,
            &ctx.bindings,
        )?
    } else {
        kotlin_constructed_type_components(callee.kind(), &segments, ctx.source)?
    };
    if callee.kind() == "simple_identifier"
        && ctx.bindings.is_shadowed(node_text(terminal, ctx.source))
    {
        return None;
    }
    Some((terminal, components))
}

/// Indexed top-level and extension callables are conservatively considered
/// regardless of visibility. Unindexed star-imported and default-imported
/// library scopes contribute no same-name competitor.
fn callable_has_competitor(
    node: Node<'_>,
    arity: Option<usize>,
    receiver: Option<&str>,
    ctx: &mut ScanCtx<'_>,
) -> bool {
    if ctx.spec.kind != TargetKind::Function {
        return false;
    }
    let mut competing = ctx.names.explicit_import_competes(ctx.spec);
    if receiver.is_none() {
        let mut scope = node;
        let mut cursor = node;
        while let Some(parent) = cursor.parent() {
            if matches!(
                parent.kind(),
                "function_declaration" | "secondary_constructor" | "lambda_literal"
            ) {
                scope = parent;
            }
            if matches!(parent.kind(), "class_body" | "source_file") {
                break;
            }
            cursor = parent;
        }
        competing |= ctx.bindings.is_shadowed(&ctx.spec.member_name);
        // A bare name in a lambda may bind to an unknown implicit receiver.
        // So may one in an extension body, through the extension receiver.
        competing |= inside_lambda(node) || inside_extension_receiver_scope(node);
        // Local declarations are not indexed; scan the enclosing function once.
        let key = (scope.start_byte(), arity);
        competing |= *ctx.callable_competitors.entry(key).or_insert_with(|| {
            let mut stack = vec![scope];
            while let Some(current) = stack.pop() {
                if current.id() != scope.id()
                    && matches!(
                        current.kind(),
                        "function_declaration" | "parameter" | "variable_declaration"
                    )
                    && first_named_child_of_kind(current, "simple_identifier")
                        .is_some_and(|name| node_text(name, ctx.source) == ctx.spec.member_name)
                {
                    return true;
                }
                stack.extend(brokk_bifrost_core::analyzer::tree_walk::named_children(
                    current,
                ));
            }
            false
        });
    }
    let mut owners = if let Some(receiver) = receiver {
        vec![receiver.to_string()]
    } else {
        ctx.enclosing_owner_fq_names(node)
    };
    if let Some(owner) = &ctx.spec.owner {
        owners.push(owner.fq_name());
    }
    competing |= owner_members_compete(owners, arity, ctx);
    // A top-level function without an extension receiver cannot be called
    // through an explicit receiver.
    let explicit_receiver = receiver.is_some();
    if let Some(global) = ctx.global_competitors.get(&(arity, explicit_receiver)) {
        return competing || *global;
    }
    let named_declarations = take_named_declarations(ctx);
    let global = named_declarations.iter().any(|candidate| {
        let top_level = !explicit_receiver && ctx.graph.index.parent_of(candidate).is_none();
        let extension = ctx
            .graph
            .index
            .signature_metadata(candidate)
            .iter()
            .any(|metadata| metadata.extension_receiver_type().is_some());
        (top_level || extension) && is_competitor(candidate, arity, ctx)
    });
    ctx.named_declarations = Some(named_declarations);
    ctx.global_competitors
        .insert((arity, explicit_receiver), global);
    competing || global
}

/// The indexed declarations named like the target, read once per file scan
/// and only when a site first needs them.
fn take_named_declarations(ctx: &mut ScanCtx<'_>) -> Vec<CodeUnit> {
    ctx.named_declarations
        .take()
        .unwrap_or_else(|| ctx.graph.definitions_by_identifier(&ctx.spec.member_name))
}

/// Whether a member of `owners` or of their ancestors could be selected
/// instead of the target. An owner whose hierarchy is not known complete
/// counts as competing.
fn owner_members_compete(owners: Vec<String>, arity: Option<usize>, ctx: &mut ScanCtx<'_>) -> bool {
    let mut competing = false;
    let mut all_owners = owners.clone();
    for owner in owners {
        let ancestors = ctx.ancestor_cache.entry(owner.clone()).or_insert_with(|| {
            let unit = type_unit(ctx.graph, &owner)?;
            let hierarchy = ctx.graph.hierarchy?;
            let answer = hierarchy.get_ancestors(&unit);
            answer.is_complete().then(|| {
                answer
                    .edges
                    .into_iter()
                    .map(|unit| unit.fq_name())
                    .collect()
            })
        });
        if let Some(ancestors) = ancestors {
            all_owners.extend(ancestors.iter().cloned());
        } else {
            competing = true;
        }
    }
    let named_declarations = take_named_declarations(ctx);
    competing |= named_declarations.iter().any(|candidate| {
        ctx.graph
            .index
            .parent_of(candidate)
            .is_some_and(|owner| all_owners.contains(&owner.fq_name()))
            && is_competitor(candidate, arity, ctx)
    });
    ctx.named_declarations = Some(named_declarations);
    competing
}

fn is_competitor(candidate: &CodeUnit, arity: Option<usize>, ctx: &ScanCtx<'_>) -> bool {
    if candidate == &ctx.spec.target {
        return false;
    }
    // Valid Kotlin requires a visible same-signature member in a subtype to override.
    if candidate.signature().is_some()
        && candidate.signature() == ctx.spec.target.signature()
        && (candidate.fq_name() == ctx.spec.fq_name
            || ctx.graph.index.parent_of(candidate).is_some_and(|owner| {
                ctx.spec
                    .declaration_owner_fq_names
                    .contains(&owner.fq_name())
            }))
    {
        return false;
    }
    if candidate.is_field() || candidate.is_class() {
        return true;
    }
    if !candidate.is_function() {
        return false;
    }
    let arities = kotlin_callable_arities(ctx.graph, candidate);
    arity.is_none_or(|arity| arities.is_empty() || arities.iter().any(|a| a.accepts(arity)))
}

/// Record a reference to a function: a call, a callable reference, or a
/// declaration that overrides it.
fn record_function_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    match node.kind() {
        "call_expression" => record_call(node, token, ctx),
        "function_declaration" => record_override_declaration(node, ctx),
        // `::topLevel` names a callable without applying it, so no arity is
        // proven and the reference is judged on the name alone.
        "callable_reference" => record_callable_reference(node, ctx),
        // `String::length` and a plain `receiver.member` read as a value both
        // parse as a navigation. One that is a call's callee is handled by the
        // call arm, so only the non-call ones land here.
        kind if kotlin_is_navigation_kind(kind) && kotlin_call_with_callee(node).is_none() => {
            record_member_access(node, token, ctx, None)
        }
        _ => {}
    }
}

/// Record a call whose callee names the target.
fn record_call(call: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(callee) = kotlin_callee(call) else {
        return;
    };
    if super::explicit_callable_member(callee).is_some() {
        return;
    }
    let arity = kotlin_call_arity(call);
    match callee.kind() {
        kind if kotlin_is_navigation_kind(kind) => {
            record_member_access(callee, token, ctx, Some(arity))
        }
        "simple_identifier" => {
            if node_text(callee, ctx.source) != ctx.spec.member_name
                || kotlin_is_declaration_name(callee)
                || !ctx.spec.accepts_arity(arity)
            {
                return;
            }
            record_bare_reference(callee, ctx, Some(arity));
        }
        _ => {}
    }
}

/// Record `receiver.member`, typed through the receiver.
fn record_member_access(
    navigation: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut ScanCtx<'_>,
    arity: Option<usize>,
) {
    let Some(member) = kotlin_navigation_member(navigation) else {
        return;
    };
    if node_text(member, ctx.source) != ctx.spec.member_name {
        return;
    }
    if arity.is_some_and(|arity| !ctx.spec.accepts_arity(arity)) {
        return;
    }
    let Some(receiver) = kotlin_navigation_receiver(navigation) else {
        return;
    };
    let receiver_fqn = receiver_type_fq_name(receiver, token, ctx, 0);
    match receiver_matches_target(receiver, token, ctx) {
        ReceiverTargetMatch::Matched
            if ctx.spec.kind == TargetKind::Function
                && (receiver_fqn.is_none()
                    || callable_has_competitor(member, arity, receiver_fqn.as_deref(), ctx)) =>
        {
            hits::push_unproven_hit(member, ctx)
        }
        ReceiverTargetMatch::Matched if receiver_is_same_owner(receiver, ctx) => {
            hits::push_self_receiver_hit(member, ctx)
        }
        ReceiverTargetMatch::Matched => hits::push_hit(member, ctx),
        // The receiver's type could not be established — a lambda parameter, an
        // inferred local, a smart cast. The reference stays visible in the
        // unproven channel rather than being guessed into the proven set or
        // dropped.
        ReceiverTargetMatch::Unresolved => hits::push_unproven_hit(member, ctx),
        // Proof the reference names a *different* declaration.
        ReceiverTargetMatch::Incompatible => {}
    }
}

/// Record a bare (receiver-less) reference to the target: an implicit-`this`
/// member, a top-level declaration of the file's own package, or an imported one.
fn record_bare_reference(token: Node<'_>, ctx: &mut ScanCtx<'_>, arity: Option<usize>) {
    // A top-level target has no receiver at all: the bare name either resolves
    // to it through the file's scope or does not.
    if ctx.spec.owner.is_none() {
        if ctx
            .names
            .resolve_callable_components(
                std::slice::from_ref(&ctx.spec.member_name),
                token.start_byte(),
            )
            .is_some_and(|resolved| resolved == ctx.spec.fq_name)
        {
            if inside_lambda(token)
                || inside_extension_receiver_scope(token)
                || callable_has_competitor(token, arity, None, ctx)
            {
                hits::push_unproven_hit(token, ctx);
            } else {
                hits::push_hit(token, ctx);
            }
        }
        return;
    }

    // A lambda or an extension declaration between the name and the enclosing
    // classes supplies an implicit receiver that Kotlin tries first. The scan
    // does not type it, so the name may bind to the target through it, or to
    // another member through it, whatever the enclosing classes declare. A
    // callable reference that writes its own receiver never reaches it.
    let implicit_receiver = inside_lambda(token) || inside_extension_receiver_scope(token);
    // A member named without a receiver is an implicit-`this` reference, which
    // is same-owner under the uniform #1014 policy — but only when the name
    // really does resolve to the target from here.
    let owners = ctx.enclosing_owner_fq_names(token);
    if let Some(found) = nearest_enclosing_member_unit(&owners, &ctx.spec.member_name, arity, ctx) {
        if found.fq_name() == ctx.spec.fq_name {
            if implicit_receiver || callable_has_competitor(token, arity, None, ctx) {
                hits::push_unproven_hit(token, ctx);
            } else {
                hits::push_self_receiver_hit(token, ctx);
            }
        } else if implicit_receiver {
            hits::push_unproven_hit(token, ctx);
        }
        // The nearest enclosing owner that declares the name is the one the
        // reference binds to; a further-out one cannot also answer it. Only an
        // untyped implicit receiver, which is nearer still, can.
        return;
    }
    if implicit_receiver {
        hits::push_unproven_hit(token, ctx);
        return;
    }
    // Not reachable through any enclosing scope: an import may still bring it in.
    if ctx
        .names
        .resolve_callable_components(
            std::slice::from_ref(&ctx.spec.member_name),
            token.start_byte(),
        )
        .is_some_and(|resolved| resolved == ctx.spec.fq_name)
    {
        if callable_has_competitor(token, arity, None, ctx) {
            hits::push_unproven_hit(token, ctx);
        } else {
            hits::push_hit(token, ctx);
        }
    }
}

/// Whether `node` lies inside a lambda literal, which may declare a receiver
/// the scan cannot see.
pub(super) fn inside_lambda(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(current) = ancestor {
        if current.kind() == "lambda_literal" {
            return true;
        }
        ancestor = current.parent();
    }
    false
}

/// Whether `node` lies inside an extension function or property, or an
/// anonymous function that may declare a receiver.
///
/// Kotlin tries an extension receiver before the dispatch receivers of the
/// enclosing classes. The grammar gives an anonymous function's receiver no
/// field, so any type written before its parameters counts as one. An accessor
/// written on the line after its property parses as the property's next
/// sibling rather than its child.
pub(super) fn inside_extension_receiver_scope(node: Node<'_>) -> bool {
    let mut ancestor = node.parent();
    while let Some(current) = ancestor {
        let receiver = match current.kind() {
            "function_declaration" | "property_declaration" => {
                current.child_by_field_name("receiver").is_some()
            }
            "getter" | "setter" => accessor_property(current)
                .is_some_and(|property| property.child_by_field_name("receiver").is_some()),
            "anonymous_function" => {
                brokk_bifrost_core::analyzer::tree_walk::named_children_iter(current)
                    .find(|child| !child.is_extra())
                    .is_some_and(|child| child.kind() != "function_value_parameters")
            }
            _ => false,
        };
        if receiver {
            return true;
        }
        ancestor = current.parent();
    }
    false
}

/// The property an accessor belongs to: its parent, or the nearest earlier
/// sibling property when the accessor was parsed beside it.
fn accessor_property(accessor: Node<'_>) -> Option<Node<'_>> {
    if let Some(parent) = accessor
        .parent()
        .filter(|parent| parent.kind() == "property_declaration")
    {
        return Some(parent);
    }
    let mut sibling = accessor.prev_named_sibling();
    while let Some(previous) = sibling {
        match previous.kind() {
            "property_declaration" => return Some(previous),
            "getter" | "setter" | "line_comment" | "multiline_comment" => {}
            _ => return None,
        }
        sibling = previous.prev_named_sibling();
    }
    None
}

/// Record `::name`, a callable reference.
fn record_callable_reference(reference: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some((None, name_node)) = crate::kotlin::syntax::kotlin_callable_reference_parts(reference)
    else {
        return;
    };
    if node_text(name_node, ctx.source) != ctx.spec.member_name {
        return;
    }
    record_bare_reference(name_node, ctx, None);
}

/// Record a declaration that *overrides* the target as a reference to it.
///
/// An override is a reference in the sense a user asking "who uses this?" means:
/// renaming the target must rename the override too, and a base declaration
/// reached only through its overrides is not dead.
fn record_override_declaration(declaration: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(name_node) = first_named_child_of_kind(declaration, "simple_identifier") else {
        return;
    };
    if node_text(name_node, ctx.source) != ctx.spec.member_name {
        return;
    }
    let Some(declared) = ctx
        .graph
        .index
        .enclosing_code_unit(ctx.file, &node_range(name_node, ctx))
    else {
        return;
    };
    if declared.fq_name() == ctx.spec.fq_name {
        // The target's own declaration site is not a usage of itself.
        return;
    }
    let Some(owner) = ctx.graph.index.parent_of(&declared) else {
        return;
    };
    if !ctx
        .spec
        .declaration_owner_fq_names
        .contains(&owner.fq_name())
    {
        return;
    }
    // An override must be callable the same way the target is. A declaration
    // that shares only the name is a different member that happens to collide,
    // not an override — Kotlin would not accept it as one either. A declaration
    // with no recorded arity is admitted: missing metadata is an absence of
    // evidence, not evidence of a mismatch.
    let arities = kotlin_callable_arities(ctx.graph, &declared);
    if arities.is_empty()
        || arities
            .iter()
            .any(|arity| ctx.spec.accepts_arity(arity.total()))
    {
        let arity = if arities.len() == 1 {
            arities.iter().next().map(|arity| arity.total())
        } else {
            None
        };
        // Which base member an override implements depends on inherited
        // declarations and signatures, not on call-site scopes.
        if owner_members_compete(vec![owner.fq_name()], arity, ctx) {
            hits::push_unproven_hit(name_node, ctx);
        } else {
            hits::push_override_declaration_hit(name_node, ctx);
        }
    }
}

fn node_range(node: Node<'_>, ctx: &ScanCtx<'_>) -> brokk_bifrost_core::analyzer::Range {
    brokk_bifrost_core::analyzer::Range {
        start_byte: node.start_byte(),
        end_byte: node.end_byte(),
        start_line: brokk_bifrost_core::text_utils::find_line_index_for_offset(
            ctx.line_starts,
            node.start_byte(),
        ),
        end_line: brokk_bifrost_core::text_utils::find_line_index_for_offset(
            ctx.line_starts,
            node.end_byte(),
        ),
    }
}

// ---------------------------------------------------------------------------
// Properties
// ---------------------------------------------------------------------------

/// Record a reference to a property, a `val`/`var` constructor parameter, or an
/// enum entry. A read and a write name the same declaration, because the index
/// records one `Field` unit for a property even with custom accessors.
fn record_property_reference(node: Node<'_>, token: QueryToken<'_>, ctx: &mut ScanCtx<'_>) {
    match node.kind() {
        // Both a read (`navigation_expression`) and the left-hand side of a
        // write (`directly_assignable_expression`) name the same declaration:
        // the index records one `Field` unit for a property even with custom
        // accessors.
        kind if kotlin_is_navigation_kind(kind) => record_member_access(node, token, ctx, None),
        "simple_identifier" => record_bare_property_reference(node, ctx),
        _ => {}
    }
}

/// Record a bare property name: `count` rather than `this.count`.
///
/// A property reference and a local of the same name are spelled identically, so
/// the local scopes decide. A local declared *inside* the class body shadows the
/// property; one declared outside it does not reach the property at all.
fn record_bare_property_reference(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    if node_text(node, ctx.source) != ctx.spec.member_name || kotlin_is_declaration_name(node) {
        return;
    }
    // A navigation's member is reached through the navigation arm, with its
    // receiver; recording it here as well would report it twice and without
    // proof.
    if node.parent().is_some_and(|parent| {
        parent.kind() == "navigation_suffix"
            || (parent.kind() == "callable_reference"
                && super::explicit_callable_member(parent).is_some())
    }) {
        return;
    }
    // A named argument's label names a parameter, not a property.
    if node
        .parent()
        .filter(|parent| parent.kind() == "value_argument")
        .is_some_and(|parent| kotlin_named_argument_label(parent, node))
    {
        return;
    }
    let shadowed = match ctx.class_scope_depths.last() {
        Some(depth) => ctx
            .bindings
            .is_shadowed_at_or_below_scope(*depth, &ctx.spec.member_name),
        None => ctx.bindings.is_shadowed(&ctx.spec.member_name),
    };
    if shadowed {
        return;
    }
    record_bare_reference(node, ctx, None);
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

fn record_type_reference(node: Node<'_>, ctx: &mut ScanCtx<'_>, types: &TypeParameterScopes) {
    match node.kind() {
        "import_header" => record_import_reference(node, ctx),
        "user_type" => record_user_type_reference(node, ctx, types),
        "simple_identifier" => record_qualifier_reference(node, ctx),
        "call_expression" => record_constructed_type_reference(node, ctx),
        // `C::class`. The bare form is the only thing a `callable_reference` can
        // be that names a type.
        "callable_reference" => record_class_literal_reference(node, ctx, types),
        // `lib.D::class`. A navigation that is not a class literal names a
        // member, which a type query does not report.
        kind if kotlin_is_navigation_kind(kind) => record_class_literal_reference(node, ctx, types),
        _ => {}
    }
}

/// Record `C::class` or `lib.D::class` — a class literal, which names the type in
/// Kotlin's *type* namespace exactly as a written type does.
///
/// Kotlin spells a bound literal (`x::class`, the runtime class of a value) the
/// same way, and the grammar cannot tell the two apart: both are one name to the
/// left of `::class`. The separator is the value namespace — a binding of that
/// name in scope proves the receiver is a value, and a value's runtime class
/// names no declaration the query could report.
fn record_class_literal_reference(
    node: Node<'_>,
    ctx: &mut ScanCtx<'_>,
    types: &TypeParameterScopes,
) {
    let Some(literal) = kotlin_class_literal_type(node) else {
        return;
    };
    let Some(segments) = kotlin_class_literal_type_segments(literal) else {
        return;
    };
    let Some(leading) = segments.first() else {
        return;
    };
    // Only the leading segment can be shadowed: `lib` of `lib.D::class` is a
    // qualifier, and a value binding can never supply one.
    if ctx.bindings.is_shadowed(node_text(*leading, ctx.source)) {
        return;
    }
    record_type_name_segments(&segments, ctx, types);
}

/// Record the type named by a constructor call written without a type
/// annotation: the `Base` of `val b = Base()`.
///
/// Kotlin spells a constructor call exactly like a function call, so the token
/// is a bare `simple_identifier` rather than a `user_type` — the arm above never
/// sees it, and the qualifier arm below only fires for a navigation *receiver*.
/// Without this, the most common way to mention a class in Kotlin (`Base()` on
/// its own) is invisible to "who uses this class?".
fn record_constructed_type_reference(call: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some(callee) = kotlin_callee(call) else {
        return;
    };
    if callee.kind() != "simple_identifier" || kotlin_is_declaration_name(callee) {
        return;
    }
    let name = node_text(callee, ctx.source);
    // A local of the same name is a value, not the class it hides.
    if name.is_empty() || name != ctx.spec.member_name || ctx.bindings.is_shadowed(name) {
        return;
    }
    let resolution = ctx
        .names
        .resolve_type_resolution(&[name.to_string()], callee.start_byte());
    record_resolved_type_hit(callee, &resolution, ctx);
}

/// How a resolved type name relates to the query target.
enum TypeResolutionMatch {
    /// The name uniquely denotes the target.
    Proven,
    /// The name is ambiguous and the target is one of its candidates.
    Unproven,
    Other,
}

fn type_resolution_match(
    resolution: &UsageTypeResolution,
    spec: &TargetSpec,
) -> TypeResolutionMatch {
    match resolution {
        UsageTypeResolution::Unique(unit) if unit.fq_name() == spec.fq_name => {
            TypeResolutionMatch::Proven
        }
        UsageTypeResolution::Ambiguous(candidates)
            if candidates.iter().any(|unit| unit.fq_name() == spec.fq_name) =>
        {
            TypeResolutionMatch::Unproven
        }
        UsageTypeResolution::Unique(_)
        | UsageTypeResolution::Ambiguous(_)
        | UsageTypeResolution::Missing => TypeResolutionMatch::Other,
    }
}

/// Record `node` as a proven hit when `resolution` uniquely names the target and
/// as an unproven one when the target is among the candidates of an ambiguous
/// name.
fn record_resolved_type_hit(
    node: Node<'_>,
    resolution: &UsageTypeResolution,
    ctx: &mut ScanCtx<'_>,
) {
    match type_resolution_match(resolution, ctx.spec) {
        TypeResolutionMatch::Proven => hits::push_hit(node, ctx),
        TypeResolutionMatch::Unproven => hits::push_unproven_hit(node, ctx),
        TypeResolutionMatch::Other => {}
    }
}

/// Record a reference to the target inside `import a.b.C`, `import a.b.C as D`,
/// or `import a.b.*`.
///
/// Only the segment that resolves to the target is recorded, and only when it is
/// the *last* segment of the path: `import lib.Base.Nested` references `Nested`,
/// and reporting `Base` as well would double-count one import. An alias records
/// at the alias token instead, because that is the name a reader would rename.
fn record_import_reference(header: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let segments = kotlin_import_header_segments(header);
    let Some(last) = segments.last().copied() else {
        return;
    };
    let path = segments
        .iter()
        .map(|segment| node_text(*segment, ctx.source))
        .collect::<Vec<_>>()
        .join(".");
    if path != ctx.spec.fq_name {
        return;
    }
    let token = first_named_child_of_kind(header, "import_alias")
        .and_then(|alias| first_named_child_of_kind(alias, "type_identifier"))
        .unwrap_or(last);
    hits::push_import_hit(token, ctx);
}

/// Record a reference to the target in a written type such as `val b: lib.Base`,
/// `class D : Base()`, or `List<Base>`.
///
/// A dotted type name is one `user_type` with one `type_identifier` per segment,
/// so each *prefix* is resolved in turn and the segment whose prefix resolves to
/// the target is the one recorded. That is what makes focusing `Outer` in
/// `Outer.Inner` a reference to `Outer` and focusing `Inner` a reference to
/// `Outer.Inner`, rather than attributing both to the outer name.
fn record_user_type_reference(
    user_type: Node<'_>,
    ctx: &mut ScanCtx<'_>,
    types: &TypeParameterScopes,
) {
    let Some(segments) = kotlin_outer_user_type_segments(user_type) else {
        return;
    };
    record_type_name_segments(&segments, ctx, types);
}

/// Record the one segment of a dotted type name whose prefix resolves to the
/// target, and stop there: `Outer.Inner` names `Outer` at its own token and
/// `Outer.Inner` at `Inner`'s, so one spelling is never attributed twice.
fn record_type_name_segments(
    segments: &[Node<'_>],
    ctx: &mut ScanCtx<'_>,
    types: &TypeParameterScopes,
) {
    if segments
        .first()
        .is_some_and(|segment| type_parameter_in_scope(types, node_text(*segment, ctx.source)))
    {
        return;
    }
    visit_resolved_type_name_prefixes(segments, ctx.source, ctx.names, |segment, resolution| {
        match type_resolution_match(&resolution, ctx.spec) {
            TypeResolutionMatch::Proven => hits::push_hit(segment, ctx),
            TypeResolutionMatch::Unproven => hits::push_unproven_hit(segment, ctx),
            TypeResolutionMatch::Other => return ControlFlow::Continue(()),
        }
        ControlFlow::Break(())
    });
}

/// Record a reference to the target used as a *qualifier*: the receiver of a
/// member access that names a type rather than a value, as in `Base.helper()` or
/// `Color.RED`.
///
/// This is the one place a bare `simple_identifier` can name a type, so it is
/// guarded three ways: the identifier must actually be a navigation receiver, it
/// must not be a declaration's own name, and it must not be shadowed by a local
/// binding — `val Base = 1; Base.length` is a property access on a string, not a
/// reference to the class.
fn record_qualifier_reference(node: Node<'_>, ctx: &mut ScanCtx<'_>) {
    let Some((navigation, name)) = kotlin_navigation_receiver_identifier(node, ctx.source) else {
        return;
    };
    if navigation.kind() != "navigation_expression"
        || name != ctx.spec.member_name
        || ctx.bindings.is_shadowed(name)
    {
        return;
    }
    let resolution = ctx
        .names
        .resolve_type_resolution(&[name.to_string()], node.start_byte());
    record_resolved_type_hit(node, &resolution, ctx);
}
