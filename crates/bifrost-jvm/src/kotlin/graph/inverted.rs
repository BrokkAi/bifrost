//! Whole-workspace inverted edge builder for Kotlin.
//!
//! The query path in [`super::extractor`] asks "does this reference name *the*
//! target?"; this asks the same question inverted — "what does this reference
//! name?" — once per file, so `usage_graph`, `callers`, `callees`, relevance
//! ranking, and dead-code detection do not have to run the query path once per
//! declaration.
//!
//! The two directions share their whole resolution backbone through
//! [`KotlinResolutionCtx`]: receiver typing, member lookup order (own members,
//! then the companion, then ancestors breadth-first), the name-resolution
//! ladder, and the published facts of issue #1345 all have one implementation.
//! What differs is only the two lexical questions a whole-workspace pass can
//! answer more cheaply — which class encloses a byte, and which declaration
//! encloses a reference — and those are the methods this module implements
//! against the per-file [`ClassRangeIndex`] the driver already builds.
//!
//! Kotlin node fqns are dotted and package-qualified (`lib.Base`,
//! `lib.Base.greet`), the same space Java and Scala resolve into, which is what
//! makes the `Jvm` realm's three builders merge into one node set without
//! double counting: each scans only files of its own language.
//!
//! Three shapes are recorded:
//!
//! - a written type (`val b: lib.Base`, `class D : Base()`, `List<Base>`, an
//!   `import`, a static/companion/object qualifier) resolves to the type's fqn,
//!   one edge per *semantic segment* so `Outer.Inner` records both;
//! - a call resolves through its receiver's type to the declaration the call
//!   binds to — which may be an ancestor's, or the companion's, so the edge
//!   lands on the real declaration rather than on a name that does not exist;
//! - a property read or write resolves the same way, to the one `Field` unit
//!   Kotlin indexes for a property.
//!
//! A receiver whose type could not be established records *unproven* inbound
//! rather than nothing, so a declaration reachable only through unresolvable
//! receivers reads as inconclusive to the dead-code detector instead of dead.
//! Same-owner calls (implicit `this`, explicit `this`, own-type/companion
//! qualifier) route through [`route_same_owner`] into that same unproven
//! channel, which is the uniform #1014 facet B / #1138 policy: a private helper
//! called only from its own class is never a proven inbound edge, and never
//! confidently dead either.

use super::extractor::{inside_extension_receiver_scope, inside_lambda};
use super::resolver::{
    KotlinNameResolver, KotlinResolutionCtx, bare_callable_unit, binding_type_fq_name,
    kotlin_callable_arities, kotlin_qualifier_navigation_components, member_unit,
    nearest_enclosing_member_unit, receiver_is_same_owner, receiver_type_fq_name, type_unit,
    visible_extension_unit,
};
use super::{
    KotlinGraphSource, kotlin_constructed_type_components, kotlin_navigation_receiver_identifier,
    kotlin_outer_user_type_segments, visit_resolved_type_name_prefixes,
};
use crate::graph_hits::{UsageTypeResolution, record_unproven_type_candidates};
use crate::kotlin::syntax::{
    kotlin_call_arity, kotlin_call_with_callee, kotlin_callee, kotlin_class_literal_type,
    kotlin_class_literal_type_segments, kotlin_constructed_type_name_nodes,
    kotlin_import_header_segments, kotlin_is_declaration_name, kotlin_is_navigation_kind,
    kotlin_named_argument_label, kotlin_navigation_member, kotlin_navigation_receiver,
    kotlin_value_declaration_name,
};
use brokk_bifrost_core::analyzer::model::{CodeUnitType, SignatureMetadata};
use brokk_bifrost_core::analyzer::query_token::QueryToken;
use brokk_bifrost_core::analyzer::tree_walk::{TreeWalkAction, walk_tree_iterative};
use brokk_bifrost_core::analyzer::usages::common::node_text;
use brokk_bifrost_core::analyzer::usages::inverted_edges::{
    ClassRangeIndex, FileEdgeScanInput, PerFileEdges,
};
use brokk_bifrost_core::analyzer::usages::local_inference::{
    LocalInferenceConfig, LocalInferenceEngine,
};
use brokk_bifrost_core::analyzer::usages::same_owner::route_same_owner;
use brokk_bifrost_core::analyzer::{CodeUnit, ProjectFile};
use brokk_bifrost_core::hash::HashMap;
use std::ops::ControlFlow;
use tree_sitter::Node;

/// Node kinds that open a Kotlin binding scope.
///
/// Kept identical to the query path's list: a binding visible to one path and
/// not the other would make find-references and `usage_graph` disagree about
/// what a name means, which is the drift the shared resolver exists to prevent.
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

/// Resolve every reference one already-parsed Kotlin file spells.
///
/// The whole-workspace fan-out that calls this stays in
/// `brokk-bifrost-analysis`: both per-file indexes it feeds in have a
/// `FileState` fast path, and `FileState` is analysis-crate-private (Ruby's
/// `forward_owner_relation_facts` precedent -- decode on that side, hand the
/// decoded facts across).
pub fn scan_file(
    graph: &KotlinGraphSource<'_>,
    token: QueryToken<'_>,
    file: &ProjectFile,
    input: &FileEdgeScanInput<'_>,
    class_ranges: ClassRangeIndex,
) -> PerFileEdges {
    let names = KotlinNameResolver::new(graph, token, file, input.root(), input.source);
    let mut alias_terminals: HashMap<String, Option<String>> = HashMap::default();
    if let Some(imports) = graph.imports {
        for import in imports.import_info_of(token, file) {
            let Some(alias) = import.alias.as_deref() else {
                continue;
            };
            let terminal = import
                .path
                .as_ref()
                .and_then(|path| path.segments.last())
                .cloned();
            if let Some(previous) = alias_terminals.get_mut(alias) {
                if previous.as_ref() != terminal.as_ref() {
                    *previous = None;
                }
            } else {
                alias_terminals.insert(alias.to_string(), terminal);
            }
        }
    }
    let mut scan = KotlinEdgeScan {
        graph,
        source: input.source,
        names: &names,
        class_ranges,
        bindings: LocalInferenceEngine::new(LocalInferenceConfig::default()),
        declared_type_cache: HashMap::default(),
        owner_chain_cache: HashMap::default(),
        alias_terminals,
        input,
        edges: PerFileEdges::default(),
    };
    walk(input.root(), token, &mut scan);
    scan.edges
}

struct KotlinEdgeScan<'a> {
    graph: &'a KotlinGraphSource<'a>,
    source: &'a str,
    names: &'a KotlinNameResolver<'a>,
    class_ranges: ClassRangeIndex,
    bindings: LocalInferenceEngine<String>,
    declared_type_cache: HashMap<CodeUnit, Option<String>>,
    /// Owner chains by the fqn of the innermost enclosing class, so the walk
    /// pays for `parent_of` once per class rather than once per reference.
    owner_chain_cache: HashMap<String, Vec<String>>,
    /// Import aliases by their visible spelling. `None` means that more than
    /// one structured import binds the spelling, or that its path was not
    /// published; such shapes stay admitted conservatively.
    alias_terminals: HashMap<String, Option<String>>,
    input: &'a FileEdgeScanInput<'a>,
    edges: PerFileEdges,
}

impl KotlinResolutionCtx for KotlinEdgeScan<'_> {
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

    /// Answered from the per-file class-span index rather than from
    /// `CodeUnitIndex::enclosing_code_unit`, because a whole-workspace pass already
    /// built the index and would otherwise pay for the same answer twice per
    /// reference.
    fn enclosing_owner_fq_names(&mut self, node: Node<'_>) -> Vec<String> {
        let Some(innermost) = self.class_ranges.enclosing_unit(node.start_byte()).cloned() else {
            return Vec::new();
        };
        let key = innermost.fq_name();
        if let Some(cached) = self.owner_chain_cache.get(&key) {
            return cached.clone();
        }
        let mut owners = Vec::new();
        let mut current = Some(innermost);
        while let Some(unit) = current {
            if unit.is_class() {
                owners.push(unit.fq_name());
            }
            current = self.graph.index.parent_of(&unit);
        }
        self.owner_chain_cache.insert(key, owners.clone());
        owners
    }

    fn declared_type_cache(&mut self) -> &mut HashMap<CodeUnit, Option<String>> {
        &mut self.declared_type_cache
    }
}

impl KotlinEdgeScan<'_> {
    /// Reject a terminal that cannot name a requested callee before entering
    /// receiver, type, or member resolution. Rooted scans intentionally leave
    /// this open through `FileEdgeScanInput`.
    fn may_match_terminal(&self, name: &str) -> bool {
        self.input.may_match_terminal(name)
    }

    /// An imported alias spells a different terminal from the declaration it
    /// binds. Use the structured import path when it is available; an
    /// unpublished or conflicting alias remains admitted rather than risking a
    /// false negative.
    fn may_match_spelled_name(&self, name: &str) -> bool {
        self.may_match_terminal(name)
            || match self.alias_terminals.get(name) {
                Some(Some(terminal)) => self.may_match_terminal(terminal),
                Some(None) => true,
                None => false,
            }
    }

    fn may_match_type_segments(&self, segments: &[Node<'_>]) -> bool {
        segments
            .iter()
            .any(|segment| self.may_match_spelled_name(node_text(*segment, self.source)))
    }

    fn record(&mut self, callee: String, node: Node<'_>) {
        self.edges.record_reference(self.input, callee, node);
    }

    /// Record a resolved type name: a unique answer is a proven edge, and each
    /// candidate of an ambiguous one is an unproven edge, so a class whose only
    /// reference is ambiguous across star imports is never reported dead (#22063).
    fn record_type_resolution(&mut self, resolution: UsageTypeResolution, node: Node<'_>) {
        match resolution {
            UsageTypeResolution::Unique(unit) => self.record(unit.fq_name(), node),
            UsageTypeResolution::Ambiguous(candidates) => record_unproven_type_candidates(
                &mut self.edges,
                self.input,
                &candidates,
                node.start_byte(),
                node.end_byte(),
            ),
            UsageTypeResolution::Missing => {}
        }
    }

    fn record_unproven(&mut self, name: &str, node: Node<'_>) {
        self.edges
            .record_unproven_name_at_node(self.input, name, node);
    }
}

fn walk(root: Node<'_>, token: QueryToken<'_>, scan: &mut KotlinEdgeScan<'_>) {
    walk_tree_iterative(
        root,
        scan,
        |node, scan| {
            let enters_scope = SCOPE_NODES.contains(&node.kind());
            if enters_scope {
                scan.bindings.enter_scope();
            }
            seed_value_declarations(node, token, scan);
            record_reference(node, token, scan);
            if enters_scope {
                TreeWalkAction::DescendWithExit
            } else {
                TreeWalkAction::Descend
            }
        },
        |scan| scan.bindings.exit_scope(),
    );
}

/// Record what each value declaration introduces: its type when the scan can
/// establish one, otherwise a *shadow* — a binding of unknown type that keeps a
/// local from being misread as the class it hides.
fn seed_value_declarations(node: Node<'_>, token: QueryToken<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some(name) = kotlin_value_declaration_name(node, scan.source) else {
        return;
    };
    let target = binding_type_fq_name(node, token, scan);
    scan.bindings.seed_or_shadow(name, target);
}

fn record_reference(node: Node<'_>, token: QueryToken<'_>, scan: &mut KotlinEdgeScan<'_>) {
    if let Some(member) = super::explicit_callable_member(node) {
        let name = crate::kotlin::declarations::kotlin_identifier_text(member, scan.source);
        for candidate in scan.names.callable_reference_names(name) {
            if !candidate.is_empty() && scan.may_match_terminal(candidate) {
                // A selected name can also denote a property or a nested
                // constructor without a separate callable in the catalog.
                for kind in [
                    CodeUnitType::Function,
                    CodeUnitType::Field,
                    CodeUnitType::Class,
                ] {
                    scan.edges.record_unproven_name_kind(
                        scan.input,
                        candidate,
                        kind,
                        member.start_byte(),
                        member.end_byte(),
                    );
                }
            }
        }
        return;
    }
    match node.kind() {
        "import_header" => record_import(node, scan),
        "user_type" => record_user_type(node, scan),
        // A superclass constructor call in a supertype list; its `user_type`
        // child records the type itself.
        "constructor_invocation" => record_constructor_invocation(node, scan),
        "call_expression" => record_call(node, token, scan),
        // `C::class` names a type; `::name` and `C::name` name a callable.
        "callable_reference" => match kotlin_class_literal_type(node) {
            Some(literal) => record_class_literal(literal, scan),
            None => record_callable_reference(node, scan),
        },
        "simple_identifier" => record_bare_identifier(node, scan),
        // A property read (`navigation_expression`) and the left-hand side of a
        // write (`directly_assignable_expression`) have the identical shape and
        // name the one `Field` unit Kotlin indexes for a property. One that is a
        // call's callee is handled by the call arm.
        kind if kotlin_is_navigation_kind(kind) && kotlin_call_with_callee(node).is_none() => {
            // `lib.D::class` is the qualified class literal, not a member access.
            match kotlin_class_literal_type(node) {
                Some(literal) => record_class_literal(literal, scan),
                None => record_member_access(node, token, scan, None),
            }
        }
        _ => {}
    }
}

/// Record `C::class` or `lib.D::class` — a class literal, which names the type in
/// Kotlin's *type* namespace exactly as a written type does.
///
/// Kotlin spells a bound literal (`x::class`, the runtime class of a value) the
/// same way, and the grammar cannot tell the two apart. The separator is the
/// value namespace: a binding of the leading name proves the receiver is a value,
/// and a value's runtime class names no declaration this pass could edge to.
fn record_class_literal(literal: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some(segments) = kotlin_class_literal_type_segments(literal) else {
        return;
    };
    let Some(leading) = segments.first() else {
        return;
    };
    // Only the leading segment can be shadowed: `lib` of `lib.D::class` is a
    // qualifier, and a value binding can never supply one.
    if scan.bindings.is_shadowed(node_text(*leading, scan.source)) {
        return;
    }
    record_type_name_segments(&segments, scan);
}

// ---------------------------------------------------------------------------
// Types
// ---------------------------------------------------------------------------

/// Record `import a.b.C` / `import a.b.C as D` at the last path segment.
///
/// A star import names a package, not a declaration, so it records nothing.
fn record_import(header: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let segments = kotlin_import_header_segments(header);
    let Some(last) = segments.last().copied() else {
        return;
    };
    let path = segments
        .iter()
        .map(|segment| node_text(*segment, scan.source))
        .collect::<Vec<_>>()
        .join(".");
    if path.is_empty()
        || !scan.may_match_terminal(node_text(last, scan.source))
        || !scan.input.is_node(&path)
    {
        return;
    }
    scan.record(path, last);
}

/// Record a written type, one edge per semantic segment.
///
/// A dotted Kotlin type name is a *single* `user_type` with one `type_identifier`
/// per segment, so each prefix is resolved in turn: `Outer.Inner` records
/// `Outer` at its own token and `Outer.Inner` at `Inner`'s, which is what makes
/// an outer type's usage count include the nested references that named it.
fn record_user_type(user_type: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    // A nested `user_type` is reached through its parent's segment walk. Generic
    // arguments sit inside `type_arguments`, not directly under their owner, so
    // they are still visited in their own right.
    let Some(segments) = kotlin_outer_user_type_segments(user_type) else {
        return;
    };
    record_type_name_segments(&segments, scan);
}

/// Record one edge per resolving prefix of a dotted type name, so an outer type's
/// usage count includes the nested references that named it.
fn record_type_name_segments(segments: &[Node<'_>], scan: &mut KotlinEdgeScan<'_>) {
    if !scan.may_match_type_segments(segments) {
        return;
    }
    visit_resolved_type_name_prefixes(segments, scan.source, scan.names, |segment, resolution| {
        scan.record_type_resolution(resolution, segment);
        ControlFlow::Continue(())
    });
}

/// Record `class D : Base(1)` — a reference to the superclass and, when the
/// class declares one, to its constructor.
fn record_constructor_invocation(node: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some(callee) = kotlin_callee(node) else {
        return;
    };
    let Some((terminal, resolution)) = resolve_constructed_type(callee, scan) else {
        return;
    };
    let arity = kotlin_call_arity(node);
    match resolution {
        UsageTypeResolution::Unique(unit) => {
            record_constructor_of(&unit.fq_name(), callee, node, arity, scan);
        }
        // The supertype's own `user_type` already records each competing
        // class as unproven.
        UsageTypeResolution::Ambiguous(candidates) => {
            record_ambiguous_constructors(&candidates, terminal, arity, scan);
        }
        UsageTypeResolution::Missing => {}
    }
}

/// The terminal token and the resolution of the type a callee constructs, for
/// the shapes a constructor call takes: a bare name, a `user_type` in a
/// supertype list, or a dotted navigation.
fn resolve_constructed_type<'tree>(
    callee: Node<'tree>,
    scan: &mut KotlinEdgeScan<'_>,
) -> Option<(Node<'tree>, UsageTypeResolution)> {
    let (terminal, segments) = kotlin_constructed_type_name_nodes(callee)?;
    if callee.kind() == "user_type" && !scan.may_match_type_segments(&segments) {
        return None;
    }
    let components = kotlin_constructed_type_components(callee.kind(), &segments, scan.source)?;
    match callee.kind() {
        "simple_identifier" => {
            let name = components.first()?;
            if name.is_empty()
                || !scan.may_match_spelled_name(name)
                || scan.bindings.is_shadowed(name)
            {
                return None;
            }
            Some((
                terminal,
                scan.names
                    .resolve_type_resolution(&components, callee.start_byte()),
            ))
        }
        "user_type" => Some((
            terminal,
            scan.names
                .resolve_type_resolution(&components, callee.start_byte()),
        )),
        kind if kotlin_is_navigation_kind(kind) => {
            if !components
                .iter()
                .any(|component| scan.may_match_spelled_name(component))
            {
                return None;
            }
            Some((
                terminal,
                scan.names
                    .resolve_type_resolution(&components, callee.start_byte()),
            ))
        }
        _ => None,
    }
}

/// Record a construction of `owner_fqn`: the class itself, and — when the class
/// declares one that accepts `arity` — its constructor.
///
/// The class reference is the load-bearing half. A Kotlin class with no
/// primary-constructor parameters has no constructor unit at all, so `Base()`
/// names only the class; and a Kotlin constructor is indexed as a *synthetic*
/// unit, which the workspace catalog excludes, so for most workspaces the class
/// edge is the only one a consumer can see.
fn record_constructor_of(
    owner_fqn: &str,
    type_node: Node<'_>,
    reference: Node<'_>,
    arity: usize,
    scan: &mut KotlinEdgeScan<'_>,
) {
    scan.record(owner_fqn.to_string(), type_node);
    let Some(owner) = type_unit(scan.graph, owner_fqn) else {
        return;
    };
    let constructor = scan
        .graph
        .structural_members(owner.fq(), owner.identifier())
        .into_iter()
        .find(|candidate| {
            if !candidate.is_function() {
                return false;
            }
            let arities = kotlin_callable_arities(scan.graph, candidate);
            arities.is_empty() || arities.iter().any(|recorded| recorded.accepts(arity))
        });
    if let Some(constructor) = constructor {
        scan.record(constructor.fq_name(), reference);
    }
}

/// Record every constructor of each competing class that accepts `arity` as
/// unproven evidence at `terminal`, the type name's last token: a call through
/// an ambiguous name may construct any of them, and proves none (#23556).
///
/// The terminal is where the forward scan reports the hit and where the
/// name-only readings of the same call record theirs, so one call stays one
/// site.
fn record_ambiguous_constructors(
    candidates: &[CodeUnit],
    terminal: Node<'_>,
    arity: usize,
    scan: &mut KotlinEdgeScan<'_>,
) {
    for owner in candidates {
        let constructors = scan
            .graph
            .structural_members(owner.fq(), owner.identifier())
            .into_iter()
            .filter(|candidate| {
                candidate.is_function()
                    && kotlin_constructor_metadata_accepts_arity(
                        scan.graph.index.signature_metadata(candidate),
                        arity,
                    )
            })
            .collect::<Vec<_>>();
        for constructor in constructors {
            scan.edges.record_unproven(
                scan.input,
                constructor.fq_name(),
                terminal.start_byte(),
                terminal.end_byte(),
            );
        }
    }
}

/// Whether a callable unit's recorded metadata admits it as a constructor of
/// `arity` arguments. A unit without metadata may be any constructor. Otherwise
/// only its constructor entries count: a same-named ordinary member
/// `fun Owner(..)` is not a constructor, and its overloads must not admit a
/// constructor's arity (#23556). Only ambiguous constructor evidence uses this;
/// the unique path keeps its own lookup (#23611).
pub(super) fn kotlin_constructor_metadata_accepts_arity(
    metadata: Vec<SignatureMetadata>,
    arity: usize,
) -> bool {
    if metadata.is_empty() {
        return true;
    }
    let constructors: Vec<SignatureMetadata> = metadata
        .into_iter()
        .filter(SignatureMetadata::callable_is_constructor)
        .collect();
    !constructors.is_empty()
        && crate::kotlin::declarations::kotlin_callable_metadata_accepts_arity(&constructors, arity)
}

/// The dotted name a navigation spells, when every link of it is a plain name.
/// Record a bare `simple_identifier` that names a *type* used as a qualifier:
/// the receiver of a member access, as in `Base.helper()` or `Color.RED`.
///
/// This is the one place a bare identifier can name a type, so it is guarded
/// three ways: it must actually be a navigation receiver, it must not be a
/// declaration's own name, and it must not be shadowed by a local — `val Base =
/// 1; Base.length` is a property access on a string, not a reference to a class.
fn record_bare_identifier(node: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some((_, name)) = kotlin_navigation_receiver_identifier(node, scan.source) else {
        return;
    };
    if !scan.may_match_spelled_name(name) || scan.bindings.is_shadowed(name) {
        return;
    }
    let resolution = scan
        .names
        .resolve_type_resolution(&[name.to_string()], node.start_byte());
    scan.record_type_resolution(resolution, node);
}

// ---------------------------------------------------------------------------
// Calls and members
// ---------------------------------------------------------------------------

fn record_call(call: Node<'_>, token: QueryToken<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some(callee) = kotlin_callee(call) else {
        return;
    };
    if super::explicit_callable_member(callee).is_some() {
        return;
    }
    let arity = kotlin_call_arity(call);
    match callee.kind() {
        kind if kotlin_is_navigation_kind(kind) => {
            // `lib.Base(1)` is a fully-qualified construction, not a member call.
            let Some(member) = kotlin_navigation_member(callee) else {
                return;
            };
            if !scan.may_match_terminal(node_text(member, scan.source)) {
                return;
            }
            // A local or parameter named like the leading segment, or a `?.`
            // link, makes this a member call on a value: no type reading.
            match kotlin_qualifier_navigation_components(callee, scan.source, &scan.bindings)
                .map_or(UsageTypeResolution::Missing, |components| {
                    scan.names
                        .resolve_type_resolution(&components, callee.start_byte())
                }) {
                UsageTypeResolution::Unique(unit) => {
                    let owner_fqn = unit.fq_name();
                    if type_unit(scan.graph, &owner_fqn).is_some() {
                        record_constructor_of(&owner_fqn, member, call, arity, scan);
                        return;
                    }
                }
                // Each competing class's accepting constructor is unproven
                // evidence. The member reading below still runs, as for a bare
                // ambiguous call.
                UsageTypeResolution::Ambiguous(candidates) => {
                    record_ambiguous_constructors(&candidates, member, arity, scan);
                }
                UsageTypeResolution::Missing => {}
            }
            record_member_access(callee, token, scan, Some(arity));
        }
        "simple_identifier" => {
            if kotlin_is_declaration_name(callee) {
                return;
            }
            let name = node_text(callee, scan.source).to_string();
            if name.is_empty() || !scan.may_match_spelled_name(&name) {
                return;
            }
            // `Base(1)` constructs a `Base`; a constructor call and a function
            // call are spelled identically, so the type reading is tried first.
            if !scan.bindings.is_shadowed(&name) {
                match scan
                    .names
                    .resolve_type_resolution(std::slice::from_ref(&name), callee.start_byte())
                {
                    UsageTypeResolution::Unique(unit) => {
                        let owner_fqn = unit.fq_name();
                        if type_unit(scan.graph, &owner_fqn).is_some() {
                            record_constructor_of(&owner_fqn, callee, call, arity, scan);
                            return;
                        }
                    }
                    // Any competing class may be the one constructed, so each
                    // is unproven evidence. A function or member of that name
                    // may be the real callee instead, so the call still goes
                    // through the callable reading below, unchanged.
                    UsageTypeResolution::Ambiguous(candidates) => {
                        record_ambiguous_constructors(&candidates, callee, arity, scan);
                        scan.record_type_resolution(
                            UsageTypeResolution::Ambiguous(candidates),
                            callee,
                        );
                    }
                    UsageTypeResolution::Missing => {}
                }
            }
            record_bare_callable(callee, &name, Some(arity), scan);
        }
        _ => {}
    }
}

/// Record `::name`, a callable reference. No arity is applied, so the reference
/// is judged on the name alone.
fn record_callable_reference(reference: Node<'_>, scan: &mut KotlinEdgeScan<'_>) {
    let Some((None, name_node)) = crate::kotlin::syntax::kotlin_callable_reference_parts(reference)
    else {
        return;
    };
    let name = node_text(name_node, scan.source).to_string();
    if name.is_empty() || !scan.may_match_spelled_name(&name) {
        return;
    }
    record_bare_callable(name_node, &name, None, scan);
}

/// Record a receiver-less reference: an implicit-`this` member, a top-level
/// declaration of the file's own package, or one an import brings in.
fn record_bare_callable(
    token: Node<'_>,
    name: &str,
    arity: Option<usize>,
    scan: &mut KotlinEdgeScan<'_>,
) {
    // A member named without a receiver is an implicit-`this` reference, which
    // is same-owner under the uniform #1014 policy. The *nearest* enclosing
    // owner that declares the name is the one the reference binds to; a
    // further-out one cannot also answer it.
    //
    // A lambda or an extension declaration supplies an implicit receiver that
    // Kotlin tries before the enclosing classes and the file scope. The scan
    // does not type it, so the name may instead bind to a member of that
    // receiver, and the declaration found here is never a proven edge. A
    // callable reference that writes its own receiver never reaches it.
    let implicit_receiver = inside_lambda(token) || inside_extension_receiver_scope(token);
    let owners = scan.enclosing_owner_fq_names(token);
    if let Some(found) = nearest_enclosing_member_unit(&owners, name, arity, scan) {
        let fqn = found.fq_name();
        route_same_owner(
            scan,
            true,
            |scan| {
                scan.edges
                    .record_unproven(scan.input, fqn, token.start_byte(), token.end_byte())
            },
            |scan| scan.record_unproven(name, token),
        );
        return;
    }
    let unit = match arity {
        Some(arity) => bare_callable_unit(name, arity, token, scan),
        None => scan
            .resolve_callable_components(
                std::slice::from_ref(&name.to_string()),
                token.start_byte(),
            )
            .and_then(|fqn| {
                scan.graph
                    .index
                    .definitions(&fqn)
                    .find(|unit| !unit.is_synthetic() && (unit.is_function() || unit.is_field()))
            }),
    };
    match unit {
        Some(unit) if implicit_receiver => scan.edges.record_unproven(
            scan.input,
            unit.fq_name(),
            token.start_byte(),
            token.end_byte(),
        ),
        Some(unit) => scan.record(unit.fq_name(), token),
        None => scan.record_unproven(name, token),
    }
}

/// Record `receiver.member`, typed through the receiver.
///
/// The edge lands on the declaration the call *binds to*, which may be an
/// ancestor's or the companion's rather than one spelled `Receiver.member` —
/// `member_unit` is the same lookup the query path uses, so the two cannot
/// disagree about which declaration a call means.
fn record_member_access(
    navigation: Node<'_>,
    token: QueryToken<'_>,
    scan: &mut KotlinEdgeScan<'_>,
    arity: Option<usize>,
) {
    let Some(member) = kotlin_navigation_member(navigation) else {
        return;
    };
    let name = node_text(member, scan.source).to_string();
    if name.is_empty() || !scan.may_match_terminal(&name) {
        return;
    }
    // A named argument's label names a parameter, not a member.
    if member
        .parent()
        .filter(|parent| parent.kind() == "value_argument")
        .is_some_and(|parent| kotlin_named_argument_label(parent, member))
    {
        return;
    }
    let Some(receiver) = kotlin_navigation_receiver(navigation) else {
        return;
    };
    // Same-owner (`this.m()`, `Owner.m()` from inside `Owner`, and the companion
    // access that spells) is recorded as unproven inbound rather than dropped:
    // a member reachable only through same-owner references is inconclusive for
    // dead code, never confidently dead.
    let same_owner = receiver_is_same_owner(receiver, scan);
    let owner_fqn = receiver_type_fq_name(receiver, token, scan, 0);
    let resolved = owner_fqn
        .as_ref()
        .and_then(|owner| member_unit(owner, &name, arity, scan))
        .map(|unit| unit.fq_name())
        // A nested type reached through its owner's name (`Outer.Inner`) is a
        // type, not a member: the reference names the nested declaration.
        .or_else(|| {
            let nested = format!("{}.{}", owner_fqn.as_ref()?, name);
            type_unit(scan.graph, &nested).map(|unit| unit.fq_name())
        })
        // An extension is declared outside the type it extends, so it is reached
        // through the receiver's type but never found among its members.
        .or_else(|| {
            let owner = owner_fqn.as_ref()?;
            visible_extension_unit(&name, token, owner, member.start_byte(), scan)
                .map(|unit| unit.fq_name())
        });
    route_same_owner(
        scan,
        same_owner,
        |scan| match &resolved {
            Some(fqn) => scan.edges.record_unproven(
                scan.input,
                fqn.clone(),
                member.start_byte(),
                member.end_byte(),
            ),
            None => scan.record_unproven(&name, member),
        },
        |scan| match &resolved {
            Some(fqn) => scan.record(fqn.clone(), member),
            // The receiver's type could not be established — a lambda parameter,
            // an inferred local, a smart cast. The site stays visible in the
            // unproven channel rather than being guessed into a proven edge.
            None => scan.record_unproven(&name, member),
        },
    );
}
