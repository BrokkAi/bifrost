//! Whole-workspace inverted edge builder for C#.
//!
//! Walks each file once and resolves every reference to the callee fqn it names,
//! via the shared [`build_edges`] driver. Like Java, C# references resolve
//! through type-name resolution ([`CSharpAnalyzer::resolve_visible_type`], which
//! honors `using` directives and the file's namespace) plus a
//! [`LocalInferenceEngine`] seeded with every local/parameter's declared type so
//! a member access's receiver can be typed:
//!
//! - a type reference (`Foo x`, `new Foo()`, `List<Foo>`) resolves to the type;
//! - `recv.Member(..)` resolves `recv`'s type to `Owner`, giving `Owner.Member`;
//! - `Type.Member(..)` (static) resolves the type directly;
//! - a bare `Member(..)` attributes to the enclosing class.
//!
//! The enclosing class is taken from a per-file class-range index (the analyzer's
//! own fqns), so unqualified calls attribute to the right class without
//! re-deriving the namespace. Receivers needing return-type inference (method
//! chains) are an unhandled recall gap, not a wrong edge.

use crate::graph::CSharpGraphSource;
use crate::graph::extractor::{
    is_declaration_name, is_unqualified_method_group_value, member_access_name,
    member_access_receiver,
};
use crate::graph::membership_scope::{
    DoubtMemo, Doubted, MembershipScopedSource, Obligation, SiteAdmission, SiteMark,
};
use crate::graph::resolver::{
    CSharpBuiltinValueArguments, UnqualifiedMethodGroupResolution, argument_count,
    class_unit_for_fq_name, collection_target_element_type_node, extension_visibility_site_key,
    for_local_variable_declarators, invocation_member_candidates_for_owner, is_type_reference_node,
    nearest_member_candidates_for_owner, node_text, object_creation_collection_target,
    object_initializer_for_label, object_initializer_owner_type_node, reference_type_text,
    resolve_arity_free_type_fq_name_at, resolve_type_fq_name_at,
    resolve_unqualified_method_group_for_owner, same_node, unqualified_member_has_local_binding,
    unqualified_member_has_structured_shadow, usage_attribute_type_candidates,
    usage_class_field_receiver_type, usage_direct_base, usage_member_declared_type_fq_name,
    usage_method_return_type_fq_name_for_arity, usage_relational_generic_call_has_type_argument,
    usage_unqualified_value_member_shadows_type, usage_visible_extension_method_candidates,
};
use crate::graph_support::CSharpSource;
use crate::graph_support::{CSharpCompilationVisibility, identity_visibility};
use crate::imports::csharp_static_using_from_import;
use crate::syntax::{
    CSharpMemberName, CSharpNamedArgumentLabel, csharp_attribute_type_names,
    csharp_conditional_member_access, csharp_constant_pattern_type_candidate,
    csharp_is_write_accessor, csharp_member_access_type_receiver, csharp_member_name,
    csharp_named_argument_label, csharp_nameof_type_candidates, csharp_relational_generic_call,
    csharp_relational_generic_call_for_argument, csharp_type_leftmost_identifier,
    csharp_type_reference_root, csharp_type_terminal_identifier,
    csharp_unqualified_invocation_for_name, map_csharp_type_arguments,
};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{
    TreeWalkAction, first_named_child_matching, walk_tree_iterative,
};
use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    ClassRangeIndex, FileEdgeScanInput, PerFileEdges, first_precise,
};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine, SymbolResolution,
};
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use std::sync::Arc;
use tree_sitter::Node;

/// One file's `caller -> callee` edges, for the whole-workspace inverted pass.
///
/// The pass's fan-out -- `build_edge_output` plus `parse_and_collect`, the
/// shared cross-language driver -- stays in `brokk-bifrost-analysis` and calls
/// this per file, so the C# half is a pure function of a parsed file and the
/// two sources.
pub fn scan_file(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    input: &FileEdgeScanInput<'_>,
) -> PerFileEdges {
    // Every lookup this file's scan makes is held to the file's compilation
    // membership.
    let membership = MembershipScopedSource::new(csharp, file);
    let mut ctx = CsScan {
        graph,
        csharp: &membership,
        membership: &membership,
        site_mark: SiteMark::default(),
        file,
        source: input.source,
        class_ranges: ClassRangeIndex::build(graph.index, file),
        using_aliases: csharp.using_aliases_of(file),
        method_group_cache: DoubtMemo::default(),
        member_cache: DoubtMemo::default(),
        extension_cache: DoubtMemo::default(),
        callee_visibility: HashMap::default(),
        input,
        edges: PerFileEdges::default(),
    };
    let mut bindings = LocalInferenceEngine::new(LocalInferenceConfig::default());
    walk(input.root(), token, &mut ctx, &mut bindings);
    ctx.edges
}

struct CsScan<'a> {
    graph: &'a CSharpGraphSource<'a>,
    csharp: &'a dyn CSharpSource,
    /// The same source as `csharp`, for its doubt accounting.
    membership: &'a MembershipScopedSource<'a>,
    /// Doubt admitted before the node now being recorded: an edge whose
    /// derivation admitted more is not proven.
    site_mark: SiteMark,
    file: &'a ProjectFile,
    source: &'a str,
    class_ranges: ClassRangeIndex,
    using_aliases: Arc<brokk_bifrost_core::retention_budget::Accounted<HashMap<String, String>>>,
    method_group_cache: DoubtMemo<(String, String), UnqualifiedMethodGroupResolution>,
    member_cache: DoubtMemo<MemberCacheKey, Vec<String>>,
    extension_cache: DoubtMemo<ExtensionCacheKey, Vec<String>>,
    /// Whether this file's compilation sees each callee identity, for this
    /// file's scan only.
    callee_visibility: HashMap<String, Option<CSharpCompilationVisibility>>,
    input: &'a FileEdgeScanInput<'a>,
    edges: PerFileEdges,
}

type ExtensionCacheKey = (
    String,
    String,
    usize,
    Option<usize>,
    usize,
    usize,
    CSharpBuiltinValueArguments,
);
type MemberCacheKey = (String, String, Option<usize>, Option<usize>);

impl CsScan<'_> {
    /// Reject a terminal that cannot name any requested callee before entering
    /// the type/member resolver. Rooted scans intentionally leave this open.
    fn may_match_terminal(&self, name: &str) -> bool {
        self.input.may_match_terminal(name)
    }

    /// Type aliases do not repeat their target's terminal in the source. Admit
    /// an alias only when its structured target is one of the requested nodes;
    /// a coincidentally matching alias spelling must not widen the candidate
    /// set to an unrelated declaration.
    fn may_match_type_candidate(&self, candidate: Node<'_>) -> bool {
        let Some(terminal) = csharp_type_terminal_identifier(candidate) else {
            // An unfamiliar structured type shape is retained conservatively.
            return true;
        };
        let name = node_text(terminal, self.source);
        if name.is_empty() {
            return true;
        }
        self.using_aliases.get(name).map_or_else(
            || self.may_match_terminal(name),
            |target| self.input.is_node(target),
        )
    }

    /// Attributes can use the source spelling without the declaration's
    /// `Attribute` suffix, so check both structured spellings before hierarchy
    /// resolution. Attribute aliases still require their exact target node.
    fn may_match_attribute_name(&self, name: Node<'_>) -> bool {
        let Some(terminal) = csharp_type_terminal_identifier(name) else {
            return true;
        };
        let raw_name = node_text(terminal, self.source);
        if raw_name.is_empty() {
            return true;
        }
        if let Some(target) = self.using_aliases.get(raw_name) {
            return self.input.is_node(target);
        }
        let candidates = csharp_attribute_type_names(name, self.source);
        candidates.is_empty()
            || candidates
                .iter()
                .any(|candidate| self.may_match_terminal(candidate))
    }

    /// The attribute classes an attribute's `name` node proves a usage of.
    fn attribute_type_candidates(&self, token: QueryToken<'_>, name: Node<'_>) -> Vec<CodeUnit> {
        usage_attribute_type_candidates(
            self.csharp,
            token,
            self.file,
            &self.class_ranges,
            name,
            self.source,
        )
    }

    /// Resolve a type reference's text to its fqn via lexical scope, then visible types.
    fn resolve_type_fqn_at(
        &self,
        token: QueryToken<'_>,
        text: &str,
        node: Node<'_>,
    ) -> Option<String> {
        resolve_type_fq_name_at(
            self.csharp,
            token,
            self.file,
            &self.class_ranges,
            text,
            node,
            self.source,
        )
    }

    /// The fqn of the smallest class declaration containing `byte`.
    fn enclosing_class(&self, byte: usize) -> Option<&str> {
        self.class_ranges.enclosing(byte)
    }

    /// Record a proven edge only where this file's compilation sees a
    /// declaration of `callee`: a member only an invisible copy declares is
    /// no edge, and one only an unproven copy declares is unproven inbound.
    fn record(&mut self, callee: String, node: Node<'_>) {
        if matches!(
            self.membership.admit_site(self.site_mark),
            SiteAdmission::Withdrawn
        ) {
            self.record_unproven_callee(callee, node);
            return;
        }
        let visibility = match self.callee_visibility.get(&callee) {
            Some(visibility) => *visibility,
            None => {
                let visibility = identity_visibility(
                    self.membership.unscoped(),
                    self.file,
                    &callee,
                    None,
                    |_| true,
                );
                self.callee_visibility.insert(callee.clone(), visibility);
                visibility
            }
        };
        match visibility {
            Some(CSharpCompilationVisibility::Visible) => {
                self.edges.record_reference(self.input, callee, node);
            }
            Some(CSharpCompilationVisibility::NotVisible) => {}
            Some(CSharpCompilationVisibility::Unresolved) | None => {
                self.record_unproven_callee(callee, node);
            }
        }
    }

    fn record_unproven(&mut self, name: &str, node: Node<'_>) {
        self.edges
            .record_unproven_name_at_node(self.input, name, node);
    }

    fn record_unproven_callee(&mut self, callee: String, node: Node<'_>) {
        self.edges
            .record_unproven(self.input, callee, node.start_byte(), node.end_byte());
    }

    #[allow(clippy::too_many_arguments)]
    fn record_nearest_member(
        &mut self,
        token: QueryToken<'_>,
        owner_fqn: &str,
        name: &str,
        node: Node<'_>,
        call_arity: Option<usize>,
        explicit_generic_arity: Option<usize>,
        same_owner: bool,
    ) {
        if !self.may_match_terminal(name) {
            return;
        }
        let key = (
            owner_fqn.to_string(),
            name.to_string(),
            explicit_generic_arity,
            call_arity,
        );
        let (graph, csharp) = (self.graph, self.csharp);
        let callees = self
            .member_cache
            .get_or_derive(key, self.membership, || {
                class_unit_for_fq_name(csharp, token, owner_fqn)
                    .map(|owner| {
                        call_arity.map_or_else(
                            || {
                                nearest_member_candidates_for_owner(
                                    graph,
                                    csharp,
                                    token,
                                    &owner,
                                    name,
                                    explicit_generic_arity,
                                )
                            },
                            |arity| {
                                invocation_member_candidates_for_owner(
                                    graph,
                                    csharp,
                                    token,
                                    &owner,
                                    name,
                                    explicit_generic_arity,
                                    arity,
                                )
                            },
                        )
                    })
                    .unwrap_or_default()
                    .into_iter()
                    .map(|candidate| candidate.fq_name())
                    .collect()
            })
            .clone();
        if !callees.is_empty() {
            for callee in callees {
                // Same-owner (`this.`, bare implicit-this, own-type static) calls
                // are unproven inbound rather than proven edges (#1138): a member
                // reachable only through same-owner calls reads INCONCLUSIVE,
                // never confidently dead.
                if same_owner {
                    self.record_unproven_callee(callee, node);
                } else {
                    self.record(callee, node);
                }
            }
            return;
        }

        let extension_callees = call_arity
            .map(|call_arity| {
                let (scope_start, scope_end) = extension_visibility_site_key(node);
                // The scan can refute a candidate on an argument's proven type
                // (#2225), so two sites that agree on owner, name, arity and
                // visibility scope can still reach different answers. The
                // evidence that decides it belongs in the key.
                let extension_key = (
                    owner_fqn.to_string(),
                    name.to_string(),
                    call_arity,
                    explicit_generic_arity,
                    scope_start,
                    scope_end,
                    CSharpBuiltinValueArguments::at_site(node, self.source),
                );
                let (graph, csharp, source, membership) =
                    (self.graph, self.csharp, self.source, self.membership);
                self.extension_cache
                    .get_or_derive(extension_key, self.membership, || {
                        let receiver_types = [owner_fqn.to_string()];
                        let found = usage_visible_extension_method_candidates(
                            csharp,
                            token,
                            graph,
                            source,
                            node,
                            &receiver_types,
                            name,
                            Some(call_arity),
                            explicit_generic_arity,
                        );
                        if found.open.is_some() {
                            membership.record(Obligation::NoExtensionMember {
                                receiver_type: format!("{receiver_types:?}"),
                            });
                        }
                        let mut extensions = found
                            .candidates
                            .into_iter()
                            .map(|extension| extension.fq_name())
                            .collect::<Vec<_>>();
                        extensions.sort();
                        extensions.dedup();
                        extensions
                    })
                    .clone()
            })
            .unwrap_or_default();
        if !extension_callees.is_empty() {
            for callee in extension_callees {
                if same_owner {
                    self.record_unproven_callee(callee, node);
                } else {
                    self.record(callee, node);
                }
            }
            return;
        }

        if callees.is_empty() {
            if explicit_generic_arity.is_some() || same_owner {
                self.record_unproven(name, node);
            } else {
                self.record(format!("{owner_fqn}.{name}"), node);
            }
        }
    }
}

const SCOPE_NODES: &[&str] = &[
    "method_declaration",
    "constructor_declaration",
    "destructor_declaration",
    "operator_declaration",
    "accessor_declaration",
    "local_function_statement",
    "lambda_expression",
    "block",
    "for_statement",
    "for_each_statement",
    "using_statement",
    "catch_clause",
];

fn walk(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut CsScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let mut state = (ctx, bindings);
    walk_tree_iterative(
        node,
        &mut state,
        |node, (ctx, bindings)| {
            let enters_scope = SCOPE_NODES.contains(&node.kind());
            if enters_scope {
                bindings.enter_scope();
                if csharp_is_write_accessor(node) {
                    bindings.declare_shadow("value");
                }
            }
            seed_declaration(node, token, ctx, bindings);
            ctx.site_mark = ctx.membership.site();
            record_reference(node, token, ctx, bindings);
            if enters_scope {
                TreeWalkAction::DescendWithExit
            } else {
                TreeWalkAction::Descend
            }
        },
        |(_, bindings)| bindings.exit_scope(),
    );
}

fn record_reference(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) {
    let recovered_method_group = csharp_relational_generic_call_for_argument(node)
        .filter(|call| {
            csharp_member_name(call.member_access).is_none_or(|member| {
                ctx.may_match_terminal(node_text(member.identifier, ctx.source))
            })
        })
        .is_some_and(|call| {
            usage_relational_generic_call_has_type_argument(
                call,
                ctx.graph,
                ctx.csharp,
                token,
                ctx.file,
                &ctx.class_ranges,
                ctx.source,
                bindings,
            )
        });
    if let Some(candidate) = csharp_constant_pattern_type_candidate(node) {
        record_structured_type_candidate(candidate, token, true, ctx, bindings);
    }
    if let Some(receiver) = csharp_member_access_type_receiver(node) {
        record_structured_type_candidate(receiver, token, true, ctx, bindings);
    }
    if let Some((operand, qualified_owner)) = csharp_nameof_type_candidates(node, ctx.source)
        && !record_arity_free_type_candidate(operand, token, ctx, bindings)
        && let Some(owner) = qualified_owner
    {
        record_arity_free_type_candidate(owner, token, ctx, bindings);
    }
    if !recovered_method_group && let Some(root) = csharp_type_reference_root(node) {
        // Record the canonical type site once. Descendant name nodes belong
        // to this same site; their shorter spans can inflate the call-site cap.
        if same_node(root, node) {
            record_structured_type_candidate(root, token, false, ctx, bindings);
        }
        return;
    }
    match node.kind() {
        "attribute" => {
            let Some(name) = node.child_by_field_name("name") else {
                return;
            };
            if !ctx.may_match_attribute_name(name) {
                return;
            }
            for candidate in ctx.attribute_type_candidates(token, name) {
                ctx.record(candidate.fq_name(), name);
            }
        }
        // A type reference (`Foo x`, `new Foo()`, generics) resolves to the type
        // node. `new Foo()`'s type child is itself a type reference, so it is
        // covered here without a separate object-creation case.
        "identifier" | "type" => {
            if node.kind() == "identifier"
                && let Some(shape) = csharp_named_argument_label(node)
            {
                // `[Svc(Lifetime = ..)]` writes a member of the attribute type,
                // so the label is a usage of that member (#1796). A plain
                // `name:` label names a parameter, which is not a declaration.
                if let CSharpNamedArgumentLabel::AttributeMember { attribute_name } = shape {
                    let name = node_text(node, ctx.source);
                    if !ctx.may_match_terminal(name) {
                        return;
                    }
                    let owners = ctx.attribute_type_candidates(token, attribute_name);
                    if owners.is_empty() {
                        ctx.record_unproven(name, node);
                    } else {
                        for owner in owners {
                            ctx.record_nearest_member(
                                token,
                                &owner.fq_name(),
                                name,
                                node,
                                None,
                                None,
                                false,
                            );
                        }
                    }
                }
                return;
            }
            if let Some(crate::structural::CSharpInitializerLabel::With {
                typed_receiver, ..
            }) = crate::structural::csharp_initializer_label(node)
            {
                let name = node_text(node, ctx.source);
                if !ctx.may_match_terminal(name) {
                    return;
                }
                if let Some(owner) = typed_receiver
                    .and_then(|receiver| receiver_type_fqn(receiver, token, ctx, bindings))
                {
                    ctx.record_nearest_member(token, &owner, name, node, None, None, false);
                } else {
                    ctx.record_unproven(name, node);
                }
                return;
            }
            if node.kind() == "identifier"
                && let Some(initializer) = object_initializer_for_label(node)
            {
                let name = node_text(node, ctx.source);
                let type_node = object_initializer_owner_type_node(initializer).or_else(|| {
                    let target = object_creation_collection_target(initializer)?;
                    collection_target_element_type_node(target, ctx.source)
                });
                if let Some(type_node) = type_node
                    && ctx.may_match_terminal(name)
                    && let Some(owner) = ctx.resolve_type_fqn_at(
                        token,
                        &reference_type_text(type_node, ctx.source),
                        type_node,
                    )
                {
                    ctx.record_nearest_member(token, &owner, name, node, None, None, false);
                } else {
                    ctx.record_unproven(name, node);
                }
                return;
            }
            if node.kind() == "identifier"
                && let Some((invocation, explicit_generic_arity)) =
                    csharp_unqualified_invocation_for_name(node)
            {
                let name = node_text(node, ctx.source);
                if unqualified_member_has_local_binding(node, ctx.source, bindings)
                    || unqualified_member_has_structured_shadow(node, ctx.source)
                    || !ctx.may_match_terminal(name)
                {
                    return;
                }
                if let Some(owner) = ctx.enclosing_class(node.start_byte()).map(str::to_string) {
                    let arity = argument_count(invocation, ctx.source);
                    let local_candidates = class_unit_for_fq_name(ctx.csharp, token, &owner)
                        .map(|owner| {
                            invocation_member_candidates_for_owner(
                                ctx.graph,
                                ctx.csharp,
                                token,
                                &owner,
                                name,
                                explicit_generic_arity,
                                arity,
                            )
                        })
                        .unwrap_or_default();
                    if local_candidates.is_empty() {
                        let imported = imported_static_invocation_candidates(
                            ctx.graph,
                            ctx.csharp,
                            token,
                            ctx.file,
                            name,
                            explicit_generic_arity,
                            arity,
                        );
                        if !imported.is_empty() {
                            for candidate in imported {
                                ctx.record(candidate.fq_name(), node);
                            }
                            return;
                        }
                    }
                    // A bare `Member(..)` is an implicit-this call on the current
                    // instance — a same-owner reference (#1138), now routed to
                    // unproven inbound. This is the inverted routing that unlocks
                    // the scan-side bare-implicit-this widening (#1014 deferral).
                    ctx.record_nearest_member(
                        token,
                        &owner,
                        name,
                        node,
                        Some(arity),
                        explicit_generic_arity,
                        true,
                    );
                }
                return;
            }
            if recovered_method_group || is_declaration_name(node) || !is_type_reference_node(node)
            {
                // Unqualified calls and method-group values attribute to the enclosing class.
                if recovered_method_group || is_unqualified_method_group_value(node, ctx.source) {
                    let Some(owner_fqn) = ctx
                        .class_ranges
                        .enclosing(node.start_byte())
                        .map(str::to_string)
                    else {
                        return;
                    };
                    let name = node_text(node, ctx.source).to_string();
                    if unqualified_member_has_local_binding(node, ctx.source, bindings)
                        || !ctx.may_match_terminal(&name)
                    {
                        return;
                    }
                    let key = (owner_fqn.clone(), name.clone());
                    let resolution =
                        if let Some(cached) = ctx.method_group_cache.get(&key, ctx.membership) {
                            cached.clone()
                        } else {
                            // An owner that does not resolve is not cached: the
                            // site records nothing, so there is no answer to reuse.
                            let derived = ctx.membership.doubted(|| {
                                let owner = class_unit_for_fq_name(ctx.csharp, token, &owner_fqn)?;
                                let resolution = resolve_unqualified_method_group_for_owner(
                                    ctx.graph, ctx.csharp, token, &owner, &name,
                                );
                                Some(match resolution {
                                    UnqualifiedMethodGroupResolution::NoMember => {
                                        resolve_imported_static_method_group(
                                            ctx.csharp, token, ctx.file, &name,
                                        )
                                    }
                                    resolution => resolution,
                                })
                            });
                            let Some(derived) = derived.transpose() else {
                                return;
                            };
                            ctx.method_group_cache.insert(key, derived).clone()
                        };
                    if matches!(&resolution, UnqualifiedMethodGroupResolution::NoMember)
                        || unqualified_member_has_structured_shadow(node, ctx.source)
                    {
                        return;
                    }
                    match resolution {
                        UnqualifiedMethodGroupResolution::Unique(candidate) => {
                            ctx.record(candidate.fq_name(), node);
                        }
                        UnqualifiedMethodGroupResolution::Ambiguous(candidates) => {
                            let mut callees = candidates
                                .into_iter()
                                .map(|candidate| candidate.fq_name())
                                .collect::<Vec<_>>();
                            callees.sort();
                            callees.dedup();
                            for callee in callees {
                                ctx.record_unproven_callee(callee, node);
                            }
                        }
                        UnqualifiedMethodGroupResolution::NoMember => {}
                    }
                }
                return;
            }
            if !ctx.may_match_type_candidate(node) {
                return;
            }
            let reference = reference_type_text(node, ctx.source);
            if let Some(fqn) = ctx.resolve_type_fqn_at(token, &reference, node) {
                ctx.record(fqn, node);
            }
        }
        "member_access_expression" | "conditional_access_expression" => {
            let access = match node.kind() {
                "member_access_expression" => {
                    member_access_receiver(node).zip(member_access_name(node))
                }
                _ => csharp_conditional_member_access(node)
                    .map(|access| (access.receiver, access.name)),
            };
            let Some((receiver, name_node)) = access else {
                return;
            };
            let Some(name_shape) = csharp_member_name(name_node) else {
                return;
            };
            let name = node_text(name_shape.identifier, ctx.source);
            if name.is_empty() {
                return;
            }
            if !ctx.may_match_terminal(name) {
                return;
            }
            if let Some(owner) = receiver_type_fqn(receiver, token, ctx, bindings) {
                let recovered_call = csharp_relational_generic_call(node).filter(|call| {
                    usage_relational_generic_call_has_type_argument(
                        *call,
                        ctx.graph,
                        ctx.csharp,
                        token,
                        ctx.file,
                        &ctx.class_ranges,
                        ctx.source,
                        bindings,
                    )
                });
                let call_arity = node
                    .parent()
                    .and_then(|parent| {
                        (parent.kind() == "invocation_expression"
                            && parent.child_by_field_name("function") == Some(node))
                        .then(|| argument_count(parent, ctx.source))
                    })
                    .or_else(|| recovered_call.map(|call| call.call_arity));
                let explicit_generic_arity = name_shape
                    .explicit_generic_arity
                    .or_else(|| recovered_call.map(|call| call.explicit_generic_arity));
                // `this.Member` / own-type-static `Owner.Member` (from within
                // `Owner`) is a same-owner reference (#1138) → unproven inbound.
                // `base.Member` and a call through another same-type variable stay
                // external.
                let same_owner = csharp_receiver_is_same_owner(receiver, token, ctx, bindings);
                ctx.record_nearest_member(
                    token,
                    &owner,
                    name,
                    name_shape.identifier,
                    call_arity,
                    explicit_generic_arity,
                    same_owner,
                );
            } else {
                ctx.record_unproven(name, name_shape.identifier);
            }
        }
        _ => {}
    }
}

fn resolve_imported_static_method_group(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &str,
) -> UnqualifiedMethodGroupResolution {
    let owners = imported_static_using_owners(csharp, token, file);

    let mut candidates = owners
        .iter()
        .flat_map(|owner| csharp.member_candidates_for_owner(owner, name))
        .filter(|candidate| imported_by_using_static(csharp, candidate))
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    match candidates.len() {
        0 => UnqualifiedMethodGroupResolution::NoMember,
        1 => UnqualifiedMethodGroupResolution::Unique(candidates.remove(0)),
        _ => UnqualifiedMethodGroupResolution::Ambiguous(candidates),
    }
}

fn imported_static_invocation_candidates(
    graph: &CSharpGraphSource<'_>,
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
    name: &str,
    explicit_generic_arity: Option<usize>,
    call_arity: usize,
) -> Vec<CodeUnit> {
    let owners = imported_static_using_owners(csharp, token, file);

    // The member lookup walks the owner's hierarchy, so a static inherited
    // from the named type's base is also admitted; C# imports only members
    // declared in the named type. A rare over-approximation.
    let mut candidates = owners
        .iter()
        .filter_map(|owner| class_unit_for_fq_name(csharp, token, owner))
        .flat_map(|owner| {
            invocation_member_candidates_for_owner(
                graph,
                csharp,
                token,
                &owner,
                name,
                explicit_generic_arity,
                call_arity,
            )
        })
        .filter(|candidate| imported_by_using_static(csharp, candidate))
        .collect::<Vec<_>>();
    candidates.sort();
    candidates.dedup();
    candidates
}

/// `using static T` imports T's static members for unqualified use, but not
/// its extension methods: those stay reachable only through extension-method
/// lookup on a receiver.
fn imported_by_using_static(csharp: &dyn CSharpSource, candidate: &CodeUnit) -> bool {
    candidate.is_function()
        && csharp.signature_metadata(candidate).iter().any(|metadata| {
            metadata.callable_is_static() && metadata.extension_receiver_type().is_none()
        })
}

fn imported_static_using_owners(
    csharp: &dyn CSharpSource,
    token: QueryToken<'_>,
    file: &ProjectFile,
) -> Vec<String> {
    let mut owners = csharp
        .usage_global_static_using_types()
        .iter()
        .map(CodeUnit::fq_name)
        .collect::<Vec<_>>();
    owners.extend(
        csharp
            .import_info_of(token, file)
            .iter()
            .filter_map(csharp_static_using_from_import)
            .map(str::to_string),
    );
    owners.sort();
    owners.dedup();
    owners
}

fn record_structured_type_candidate(
    candidate: Node<'_>,
    token: QueryToken<'_>,
    reject_value_receiver: bool,
    ctx: &mut CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    if !ctx.may_match_type_candidate(candidate) {
        return false;
    }
    let Some(reference) =
        structured_type_candidate_reference(candidate, token, reject_value_receiver, ctx, bindings)
    else {
        return false;
    };
    if let Some(fqn) = ctx.resolve_type_fqn_at(token, &reference, candidate) {
        ctx.record(fqn, candidate);
        true
    } else {
        false
    }
}

fn record_arity_free_type_candidate(
    candidate: Node<'_>,
    token: QueryToken<'_>,
    ctx: &mut CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    if !ctx.may_match_type_candidate(candidate) {
        return false;
    }
    let Some(reference) =
        structured_type_candidate_reference(candidate, token, true, ctx, bindings)
    else {
        return false;
    };
    if let Some(fqn) = resolve_arity_free_type_fq_name_at(
        ctx.csharp,
        token,
        ctx.file,
        &ctx.class_ranges,
        &reference,
        candidate,
        ctx.source,
    ) {
        ctx.record(fqn, candidate);
        true
    } else {
        false
    }
}

fn structured_type_candidate_reference(
    candidate: Node<'_>,
    token: QueryToken<'_>,
    reject_value_receiver: bool,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    if reject_value_receiver {
        let leftmost = csharp_type_leftmost_identifier(candidate)?;
        if unqualified_value_shadows_type(leftmost, token, ctx, bindings) {
            return None;
        }
    }
    Some(reference_type_text(candidate, ctx.source))
}

fn unqualified_value_shadows_type(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    let name = node_text(node, ctx.source);
    !bindings.resolve_symbol(name).is_unknown()
        || unqualified_member_has_structured_shadow(node, ctx.source)
        || usage_unqualified_value_member_shadows_type(
            node, name, ctx.graph, ctx.csharp, token, ctx.file, ctx.source,
        )
}

/// Whether a member-access receiver is a same-owner receiver: an explicit `this`
/// receiver, or the owner type itself for an own-type static call
/// (`Owner.StaticMember` from within `Owner`). A `base` receiver, or a call
/// through a differently-named local/parameter — even one of the same type —
/// stays external (#1138). Mirrors Java's `method_invocation_receiver_is_same_owner`.
fn csharp_receiver_is_same_owner(
    receiver: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> bool {
    let Some(enclosing_owner) = ctx.enclosing_class(receiver.start_byte()) else {
        return false;
    };
    match receiver.kind() {
        "this" => true,
        "base" => false,
        "identifier" | "qualified_name" | "generic_name" => {
            let name = node_text(receiver, ctx.source);
            if name.is_empty() {
                return false;
            }
            // A typed or shadowed local/parameter is a value of some type, not the
            // own type used as a static receiver — a different instance.
            if first_precise(bindings, name).is_some() || bindings.is_shadowed(name) {
                return false;
            }
            ctx.resolve_type_fqn_at(token, &reference_type_text(receiver, ctx.source), receiver)
                .is_some_and(|receiver_fqn| receiver_fqn == enclosing_owner)
        }
        _ => false,
    }
}

/// The fqn of a receiver expression's type, for the shapes that resolve without
/// return-type inference.
fn receiver_type_fqn(
    receiver: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    resolve_type_steps(vec![TypeStep::Receiver(receiver)], token, ctx, bindings)
}

fn seed_declaration(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    match node.kind() {
        "parameter" => {
            let (Some(name), Some(type_node)) = (
                node.child_by_field_name("name"),
                node.child_by_field_name("type"),
            ) else {
                return;
            };
            let resolved = ctx.membership.doubted(|| {
                ctx.resolve_type_fqn_at(
                    token,
                    &reference_type_text(type_node, ctx.source),
                    type_node,
                )
            });
            seed_typed(name, resolved, ctx, bindings);
        }
        "variable_declaration" => seed_variable_declaration(node, token, ctx, bindings),
        _ => {}
    }
}

fn seed_variable_declaration(
    node: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    for_local_variable_declarators(node, ctx.source, |type_node, type_text, child| {
        let Some(name) = child.child_by_field_name("name") else {
            return;
        };
        // `var x = new Foo()` infers from the initializer; other `var` is unknown.
        let resolved = ctx.membership.doubted(|| {
            if type_text == "var" {
                var_initializer_type(child, token, ctx, bindings)
            } else {
                ctx.resolve_type_fqn_at(token, type_text, type_node)
            }
        });
        seed_typed(name, resolved, ctx, bindings);
    });
}

/// Bind `name` to its `resolved` type and whether deriving it admitted
/// membership doubt. A binding holds no provenance, so a doubted type only
/// shadows the name: its uses then prove no edge.
fn seed_typed(
    name: Node<'_>,
    resolved: Doubted<Option<String>>,
    ctx: &CsScan<'_>,
    bindings: &mut LocalInferenceEngine<String>,
) {
    let binding_name = node_text(name, ctx.source);
    if binding_name.is_empty() {
        return;
    }
    let (resolved, doubted) = resolved.into_parts();
    bindings.seed_or_shadow(binding_name.to_string(), resolved.filter(|_| !doubted));
}

/// Infer from the declarator's initializer expression itself.
fn var_initializer_type(
    declarator: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    let initializer = variable_declarator_initializer(declarator)?;
    expression_type_fqn(initializer, token, ctx, bindings)
}

use crate::syntax::variable_declarator_initializer;

fn expression_type_fqn(
    expression: Node<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    resolve_type_steps(vec![TypeStep::Expression(expression)], token, ctx, bindings)
}

/// A receiver chain has one dependent expression at each level. Resolve its
/// leaf first, then apply the member/call continuations without Rust recursion.
enum TypeStep<'tree> {
    Expression(Node<'tree>),
    Receiver(Node<'tree>),
    Member(Node<'tree>),
    Call {
        invocation: Node<'tree>,
        name: Node<'tree>,
    },
}

fn resolve_type_steps(
    mut pending: Vec<TypeStep<'_>>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> Option<String> {
    let mut resolved = None;
    while let Some(step) = pending.pop() {
        match step {
            TypeStep::Receiver(receiver) => match receiver.kind() {
                "parenthesized_expression" | "checked_expression" => {
                    pending.push(TypeStep::Receiver(first_named_child_matching(
                        receiver,
                        |child| !child.is_extra(),
                    )?));
                }
                "identifier" => {
                    let name = node_text(receiver, ctx.source);
                    resolved =
                        match unqualified_value_type_fqn(receiver, token, name, ctx, bindings) {
                            SymbolResolution::Precise(targets) if targets.len() == 1 => {
                                targets.into_iter().next()
                            }
                            SymbolResolution::Unknown if !bindings.is_shadowed(name) => {
                                ctx.resolve_type_fqn_at(token, name, receiver)
                            }
                            SymbolResolution::Precise(_)
                            | SymbolResolution::Ambiguous
                            | SymbolResolution::Unknown => None,
                        };
                }
                "this" => {
                    resolved = ctx
                        .enclosing_class(receiver.start_byte())
                        .map(str::to_string)
                }
                "base" => {
                    resolved = ctx
                        .enclosing_class(receiver.start_byte())
                        .and_then(|owner| class_unit_for_fq_name(ctx.csharp, token, owner))
                        .and_then(|owner| usage_direct_base(ctx.graph, ctx.csharp, token, &owner))
                        .map(|owner| owner.fq_name())
                }
                "qualified_name" | "generic_name" => {
                    resolved = ctx.resolve_type_fqn_at(
                        token,
                        &reference_type_text(receiver, ctx.source),
                        receiver,
                    );
                }
                "invocation_expression"
                | "cast_expression"
                | "as_expression"
                | "member_access_expression"
                | "conditional_access_expression" => {
                    pending.push(TypeStep::Expression(receiver));
                }
                _ => return None,
            },
            TypeStep::Expression(expression) => match expression.kind() {
                "object_creation_expression" => {
                    let type_node = expression.child_by_field_name("type")?;
                    resolved = ctx.resolve_type_fqn_at(
                        token,
                        &reference_type_text(type_node, ctx.source),
                        type_node,
                    );
                }
                "parenthesized_expression" | "checked_expression" => {
                    pending.push(TypeStep::Expression(first_named_child_matching(
                        expression,
                        |child| !child.is_extra(),
                    )?));
                }
                "cast_expression" | "as_expression" => {
                    let type_node = expression.child_by_field_name(
                        if expression.kind() == "cast_expression" {
                            "type"
                        } else {
                            "right"
                        },
                    )?;
                    resolved = ctx.resolve_type_fqn_at(
                        token,
                        &reference_type_text(type_node, ctx.source),
                        type_node,
                    );
                }
                "identifier" => {
                    let name = node_text(expression, ctx.source);
                    resolved =
                        match unqualified_value_type_fqn(expression, token, name, ctx, bindings) {
                            SymbolResolution::Precise(targets) if targets.len() == 1 => {
                                targets.into_iter().next()
                            }
                            SymbolResolution::Precise(_)
                            | SymbolResolution::Ambiguous
                            | SymbolResolution::Unknown => None,
                        };
                }
                "member_access_expression" | "conditional_access_expression" => {
                    let (receiver, name) = type_member_access(expression)?;
                    pending.push(TypeStep::Member(name));
                    pending.push(TypeStep::Receiver(receiver));
                }
                "invocation_expression" => {
                    let function = expression.child_by_field_name("function")?;
                    match function.kind() {
                        "identifier" | "generic_name" => {
                            resolved = ctx
                                .enclosing_class(expression.start_byte())
                                .map(str::to_string);
                            pending.push(TypeStep::Call {
                                invocation: expression,
                                name: function,
                            });
                        }
                        "member_access_expression" | "conditional_access_expression" => {
                            let (receiver, name) = type_member_access(function)?;
                            pending.push(TypeStep::Call {
                                invocation: expression,
                                name,
                            });
                            pending.push(TypeStep::Receiver(receiver));
                        }
                        _ => return None,
                    }
                }
                _ => return None,
            },
            TypeStep::Member(name_node) => {
                let owner = class_unit_for_fq_name(ctx.csharp, token, &resolved.take()?)?;
                let name = csharp_member_name(name_node)?;
                resolved = usage_member_declared_type_fq_name(
                    ctx.csharp,
                    token,
                    &owner,
                    node_text(name.identifier, ctx.source),
                );
            }
            TypeStep::Call { invocation, name } => {
                let owner = class_unit_for_fq_name(ctx.csharp, token, &resolved.take()?)?;
                let name = csharp_member_name(name)?;
                let type_arguments = resolved_type_arguments(name, token, ctx);
                resolved = method_return_type_for_call(
                    ctx,
                    token,
                    &owner,
                    node_text(name.identifier, ctx.source),
                    argument_count(invocation, ctx.source),
                    name.explicit_generic_arity,
                    type_arguments.as_deref(),
                );
            }
        }
    }
    resolved
}

fn type_member_access(node: Node<'_>) -> Option<(Node<'_>, Node<'_>)> {
    match node.kind() {
        "member_access_expression" => {
            Some((member_access_receiver(node)?, member_access_name(node)?))
        }
        "conditional_access_expression" => {
            let access = csharp_conditional_member_access(node)?;
            Some((access.receiver, access.name))
        }
        _ => unreachable!("type continuation requires a member access"),
    }
}

fn unqualified_value_type_fqn(
    node: Node<'_>,
    token: QueryToken<'_>,
    name: &str,
    ctx: &CsScan<'_>,
    bindings: &LocalInferenceEngine<String>,
) -> SymbolResolution<String> {
    match bindings.resolve_symbol(name) {
        SymbolResolution::Unknown if !bindings.is_shadowed(name) => {
            usage_class_field_receiver_type(
                node, name, ctx.graph, ctx.csharp, token, ctx.file, ctx.source,
            )
        }
        resolution => resolution,
    }
}

fn method_return_type_for_call(
    ctx: &CsScan<'_>,
    token: QueryToken<'_>,
    owner: &CodeUnit,
    method_name: &str,
    arity: usize,
    explicit_generic_arity: Option<usize>,
    explicit_type_arguments: Option<&[String]>,
) -> Option<String> {
    usage_method_return_type_fq_name_for_arity(
        ctx.csharp,
        token,
        owner,
        method_name,
        Some(arity),
        explicit_generic_arity,
        explicit_type_arguments,
    )
}

fn resolved_type_arguments(
    name: CSharpMemberName<'_>,
    token: QueryToken<'_>,
    ctx: &CsScan<'_>,
) -> Option<Vec<String>> {
    map_csharp_type_arguments(name.type_arguments, |argument| {
        ctx.resolve_type_fqn_at(token, &reference_type_text(argument, ctx.source), argument)
    })
}
